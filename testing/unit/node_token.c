// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <shirudo/string.h>

#include "crypto.h"
#include "node_token.h"
#include "unit.h"

#define NONCE	\
	"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"
#define TENANT	"YWNtZS10ZW5hbnQtdG9rZW4tMDE"
#define TOKEN	"eyJhbGciOiJFZERTQSJ9.eyJhdWQiOiJub2RlIn0.c2ln"
#define CHALLENGE(schema, nonce, session)	\
	"{\"schema\":\"" schema "\",\"nonce\":\"" nonce	\
	"\",\"session\":\"" session "\"}"
#define RESULT(members)	\
	"{\"schema\":\"shirudo.node.result/1\"," members "}"
#define ISSUED(token, life, node)	\
	RESULT("\"status\":\"issued\",\"token\":\"" token	\
	       "\",\"expires_in\":" life ",\"node_id\":\"" node "\"")

static int challenge(const char *doc, struct node_challenge *out)
{
	return node_challenge_parse(doc, strlen(doc), out);
}

static int result(const char *doc, struct node_result *out)
{
	return node_result_parse(doc, strlen(doc), out);
}

static void key_of(__u8 first, struct node_key *key)
{
	__u8 seed[NODE_KEY_SEED_LEN] = { first };

	ASSERT_EQ(node_key_from_seed(seed, key), 0);
}

static void a_token_is_renewed_past_half_of_its_life(void)
{
	struct node_token token = { .asked = 1000, .life = 3600 };

	EXPECT_EQ(node_token_age(&token, 1000), NODE_TOKEN_FRESH);
	EXPECT_EQ(node_token_age(&token, 2799), NODE_TOKEN_FRESH);
	EXPECT_EQ(node_token_age(&token, 2800), NODE_TOKEN_RENEW);
	EXPECT_EQ(node_token_age(&token, 4599), NODE_TOKEN_RENEW);
	EXPECT_EQ(node_token_age(&token, 4600), NODE_TOKEN_EXPIRED);
	EXPECT_EQ(node_token_age(&token, ~0ULL), NODE_TOKEN_EXPIRED);
	EXPECT_EQ(node_token_age(&token, 999), NODE_TOKEN_EXPIRED);
}

static void requests_name_the_key_and_only_enrollment_the_tenant(void)
{
	char doc[NODE_REQUEST_MAX];
	struct node_key key;
	size_t len;

	key_of(1, &key);
	ASSERT_EQ(node_enroll_emit(&key, TENANT, doc, sizeof(doc), &len), 0);
	EXPECT_EQ(strlen(doc), len);
	EXPECT_TRUE(span_find(doc, len, "\"schema\":\"shirudo.node.enroll/1\""));
	EXPECT_TRUE(span_find(doc, len, "\"public_key\":\"MIIK"));
	EXPECT_TRUE(span_find(doc, len, "\"tenant_token\":\"" TENANT "\""));
	EXPECT_EQ(node_enroll_emit(&key, "short", doc, sizeof(doc), &len),
		  -EINVAL);
	EXPECT_EQ(node_enroll_emit(&key, TENANT, doc, 1024, &len), -E2BIG);

	memset(key.id, 0xab, sizeof(key.id));
	ASSERT_EQ(node_renew_emit(key.id, doc, sizeof(doc), &len), 0);
	EXPECT_TRUE(span_find(doc, len, "\"schema\":\"shirudo.node.renew/1\""));
	EXPECT_TRUE(span_find(doc, len, "\"node_key\":\"abababab"));
	EXPECT_FALSE(span_find(doc, len, "tenant_token"));
	node_key_clear(&key);
}

/* Whether the answer in doc signs tag, the key's ID and the nonce. */
static bool answers(const struct node_key *key, const char *doc, size_t len,
		    const char *tag, const struct node_challenge *asked)
{
	static const char member[] = "\"signature\":\"";
	const char *text = span_find(doc, len, member);
	__u8 message[128], signature[NODE_KEY_SIGNATURE_LEN + 3];
	const __u8 *der = key->public;
	size_t signature_len, n = strlen(tag) + 1;
	EVP_MD_CTX *ctx;
	EVP_PKEY *pkey;
	bool ok;

	memcpy(message, tag, n);
	memcpy(message + n, key->id, sizeof(key->id));
	memcpy(message + n + sizeof(key->id), asked->nonce,
	       sizeof(asked->nonce));
	n += sizeof(key->id) + sizeof(asked->nonce);
	if (!text ||
	    base64_decode(text + sizeof(member) - 1,
			  BASE64_LEN(NODE_KEY_SIGNATURE_LEN), signature,
			  sizeof(signature), &signature_len))
		return false;
	pkey = d2i_PUBKEY(NULL, &der, sizeof(key->public));
	ctx = EVP_MD_CTX_new();
	ok = pkey && ctx &&
	     EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, pkey,
				     NULL) == 1 &&
	     EVP_DigestVerify(ctx, signature, signature_len, message, n) == 1;
	EVP_MD_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	return ok;
}

static void an_answer_signs_the_nonce_for_one_purpose(void)
{
	struct node_challenge asked = { .session = "AbC_d-9" };
	char doc[NODE_REQUEST_MAX];
	struct node_key key;
	size_t len;

	memset(asked.nonce, 0x0f, sizeof(asked.nonce));
	key_of(2, &key);
	ASSERT_EQ(node_answer_emit(&key, NODE_RENEW, &asked, doc, sizeof(doc),
				   &len), 0);
	EXPECT_TRUE(span_find(doc, len, "\"session\":\"AbC_d-9\""));
	EXPECT_TRUE(answers(&key, doc, len, "shirudo-node-renew/1", &asked));
	EXPECT_FALSE(answers(&key, doc, len, "shirudo-node-enroll/1", &asked));
	ASSERT_EQ(node_answer_emit(&key, NODE_ENROLL, &asked, doc, sizeof(doc),
				   &len), 0);
	EXPECT_TRUE(answers(&key, doc, len, "shirudo-node-enroll/1", &asked));
	asked.nonce[31] ^= 1;
	EXPECT_FALSE(answers(&key, doc, len, "shirudo-node-enroll/1", &asked));
	EXPECT_EQ(node_answer_emit(&key, NODE_ENROLL, &asked, doc, 4096, &len),
		  -E2BIG);
	node_key_clear(&key);
}

static void a_challenge_has_a_nonce_and_a_session(void)
{
	struct node_challenge out;

	ASSERT_EQ(challenge(CHALLENGE("shirudo.node.challenge/1", NONCE,
				      "AbC_d-9"), &out), 0);
	EXPECT_EQ(out.nonce[31], 0x0f);
	EXPECT_STREQ(out.session, "AbC_d-9");
	EXPECT_EQ(challenge(CHALLENGE("shirudo.enroll.challenge/1", NONCE,
				      "AbC"), &out), -EINVAL);
	EXPECT_EQ(out.session[0], '\0');
	EXPECT_EQ(challenge(CHALLENGE("shirudo.node.challenge/1", "0f0f",
				      "AbC"), &out), -EINVAL);
	EXPECT_EQ(challenge(CHALLENGE("shirudo.node.challenge/1", NONCE, ""),
			    &out), -EINVAL);
	EXPECT_EQ(challenge(CHALLENGE("shirudo.node.challenge/1", NONCE,
				      "a b"), &out), -EINVAL);
	EXPECT_EQ(challenge("{}", &out), -EINVAL);
}

static void a_result_is_issued_whole_or_refused_with_a_reason(void)
{
	static struct node_result out;

	ASSERT_EQ(result(ISSUED(TOKEN, "3600", "rack3-node07"), &out), 0);
	EXPECT_TRUE(out.issued);
	EXPECT_STREQ(out.token, TOKEN);
	EXPECT_EQ(out.expires_in, 3600);
	EXPECT_STREQ(out.node_id, "rack3-node07");
	EXPECT_EQ(result(ISSUED(TOKEN, "59", "n"), &out), -EINVAL);
	EXPECT_EQ(out.token[0], '\0');
	EXPECT_EQ(result(ISSUED(TOKEN, "86401", "n"), &out), -EINVAL);
	EXPECT_EQ(result(ISSUED(TOKEN, "-1", "n"), &out), -EINVAL);
	EXPECT_EQ(result(ISSUED("", "3600", "n"), &out), -EINVAL);
	EXPECT_EQ(result(ISSUED("a\\nb", "3600", "n"), &out), -EINVAL);
	EXPECT_EQ(result(ISSUED(TOKEN, "3600", ""), &out), -EINVAL);
	EXPECT_EQ(result(ISSUED(TOKEN, "3600", "a\\nb"), &out), -EINVAL);

	ASSERT_EQ(result(RESULT("\"status\":\"refused\",\"reason\":\"blocked\""),
			 &out), 0);
	EXPECT_FALSE(out.issued);
	EXPECT_EQ(out.reason, NODE_REASON_BLOCKED);
	ASSERT_EQ(result(RESULT("\"status\":\"refused\",\"reason\":\"unknown\""),
			 &out), 0);
	EXPECT_EQ(out.reason, NODE_REASON_UNKNOWN);
	EXPECT_EQ(result(RESULT("\"status\":\"refused\",\"reason\":\"other\""),
			 &out), -EINVAL);
	EXPECT_EQ(result(RESULT("\"status\":\"refused\""), &out), -EINVAL);
	EXPECT_EQ(result(RESULT("\"status\":\"refused\",\"reason\":\"policy\","
				"\"token\":\"" TOKEN "\""), &out), -EINVAL);
	EXPECT_EQ(out.token[0], '\0');
}

static void the_kept_token_reads_back_as_written(void)
{
	static char text[NODE_TOKEN_FILE_MAX + 1];
	static struct node_token token, again;
	size_t len, whole;

	memset(token.key_id, 0xab, sizeof(token.key_id));
	memset(token.url, 'u', sizeof(token.url) - 1);
	token.asked = ~0ULL;
	token.life = NODE_TOKEN_LIFE_MAX;
	memset(token.token, 'A', NODE_TOKEN_MAX);
	ASSERT_EQ(node_token_emit(&token, text, sizeof(text), &whole), 0);
	ASSERT_EQ(node_token_parse(text, whole, &again), 0);
	EXPECT_EQ(memneq_explicit(&token, &again, sizeof(token)), 0);
	for (len = 0; len < whole; len++)
		ASSERT_EQ(node_token_parse(text, len, &again), -EINVAL);
	EXPECT_EQ(again.token[0], '\0');
	token.life = 1;
	EXPECT_EQ(node_token_emit(&token, text, sizeof(text), &len), -EINVAL);
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_token_is_renewed_past_half_of_its_life),
	UNIT_CASE(requests_name_the_key_and_only_enrollment_the_tenant),
	UNIT_CASE(an_answer_signs_the_nonce_for_one_purpose),
	UNIT_CASE(a_challenge_has_a_nonce_and_a_session),
	UNIT_CASE(a_result_is_issued_whole_or_refused_with_a_reason),
	UNIT_CASE(the_kept_token_reads_back_as_written),
	{}
};

UNIT_SUITE(node_token, cases);
