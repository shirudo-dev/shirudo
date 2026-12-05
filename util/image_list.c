// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include <errno.h>
#include <string.h>

#include "hex.h"
#include "image_list.h"
#include "json.h"
#include "permission.h"

enum {
	ENTRY_NAME,
	ENTRY_ROOT_HASH,
	ENTRY_EXTERNAL,
	ENTRY_PROGRAMS,
	ENTRY_FIELDS,
};

/* The programs of the entry being read, and the grant of the one in turn. */
struct list_parse {
	struct image_list *list;
	struct json_field *entry;
	char name[IMAGE_NAME_MAX];
	char root_hash[65];
	int external;
	char permission[IMAGE_NAME_MAX];
	__u64 granted;
	struct image_program programs[IMAGE_ENTRY_PROGRAMS_MAX];
	size_t n_programs;
};

bool image_name_valid(const char *name, size_t len)
{
	size_t i;

	if (!len || len >= IMAGE_NAME_MAX || name[0] == '-' ||
	    name[len - 1] == '-')
		return false;
	for (i = 0; i < len; i++)
		if (!(name[i] >= 'a' && name[i] <= 'z') &&
		    !(name[i] >= '0' && name[i] <= '9') && name[i] != '-')
			return false;
	return true;
}

bool image_program_path_valid(const char *path, size_t len)
{
	size_t i, start = 1, depth = 0;

	if (len < 2 || len >= IMAGE_PROGRAM_PATH_MAX || path[0] != '/')
		return false;
	for (i = 1; i <= len; i++) {
		if (i < len && path[i] != '/')
			continue;
		if (i == start || span_equals(path + start, i - start, ".") ||
		    span_equals(path + start, i - start, ".."))
			return false;
		start = i + 1;
		depth++;
	}
	return depth <= IMAGE_PROGRAM_PATH_DEPTH;
}

/* One name of the array that a path maps to. */
static int program_permission(void *ctx)
{
	struct list_parse *parse = ctx;
	__u64 bit;

	if (permissions_parse(parse->permission, strlen(parse->permission),
			      &bit) ||
	    (bit & (bit - 1)) || (parse->granted & bit))
		return -EINVAL;
	parse->granted |= bit;
	return 0;
}

/* A path of the programs object, after its array of names. */
static int program_add(void *ctx, const char *path)
{
	struct list_parse *parse = ctx;
	struct image_program *program;
	__u64 granted = parse->granted;
	size_t i;

	parse->granted = 0;
	if (!granted || !image_program_path_valid(path, strlen(path)))
		return -EINVAL;
	for (i = 0; i < parse->n_programs; i++)
		if (!strcmp(parse->programs[i].path, path))
			return -EEXIST;
	if (parse->n_programs == IMAGE_ENTRY_PROGRAMS_MAX)
		return -E2BIG;
	program = &parse->programs[parse->n_programs++];
	memset(program, 0, sizeof(*program));
	if (strscpy(program->path, path, sizeof(program->path)) < 0)
		return -EINVAL;
	program->permissions = granted;
	return 0;
}

static int list_add(void *ctx)
{
	struct list_parse *parse = ctx;
	struct image_list *list = parse->list;
	struct image_list_entry *image;
	size_t i, n_programs = parse->n_programs;

	parse->n_programs = 0;
	if (!parse->entry[ENTRY_NAME].seen ||
	    !parse->entry[ENTRY_ROOT_HASH].seen ||
	    !image_name_valid(parse->name, strlen(parse->name)) ||
	    strlen(parse->root_hash) != 64 ||
	    !hex_is_lower(parse->root_hash, 64))
		return -EINVAL;
	if (list->n == IMAGE_PROGRAMS_MAX)
		return -E2BIG;
	image = &list->images[list->n];
	if (hex_decode(parse->root_hash, image->root_hash, 32))
		return -EINVAL;
	for (i = 0; i < list->n; i++)
		if (!strcmp(list->images[i].name, parse->name) ||
		    !memcmp(list->images[i].root_hash, image->root_hash, 32))
			return -EEXIST;
	if (strscpy(image->name, parse->name, sizeof(image->name)) < 0)
		return -EINVAL;
	/* The value of an entry that names none is that of the one before. */
	image->external = parse->entry[ENTRY_EXTERNAL].seen && parse->external;
	memcpy(image->programs, parse->programs,
	       n_programs * sizeof(parse->programs[0]));
	image->n_programs = n_programs;
	list->n++;
	return 0;
}

/* The keys of a list that its format does not define, and where they are. */
struct list_strays {
	bool list;
	__u64 images;	/* a bit for each image, by its place in the list */
};

/* A walk of a list for the keys of the list and of each image. */
struct list_keys {
	const struct json_field *top, *entry;
	size_t n_top, n_entry;
	const char *images;	/* the key of the images */
	__u32 depth;
	bool in_images;		/* the value of that key is being read, */
	bool in_array;		/* and it is an array, */
	size_t image;		/* at this image of it, counted from 1 */
	struct list_strays strays;
};

static bool key_defined(const struct json_field *fields, size_t n,
			const char *key)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (!strcmp(fields[i].key, key))
			return true;
	return false;
}

static int keys_open(void *ctx, bool array)
{
	struct list_keys *keys = ctx;

	if (keys->depth == 1)
		keys->in_array = array;
	else if (keys->depth == 2 && keys->in_images && keys->in_array &&
		 !array)
		keys->image++;
	keys->depth++;
	return 0;
}

static int keys_close(void *ctx, bool array)
{
	struct list_keys *keys = ctx;

	keys->depth--;
	return 0;
}

/*
 * The keys of the list are at the first level and those of an image at
 * the third. The paths of its programs lie deeper and are any text.
 */
static int keys_key(void *ctx, const char *key)
{
	struct list_keys *keys = ctx;

	if (keys->depth == 1) {
		keys->in_images = !strcmp(key, keys->images);
		if (!key_defined(keys->top, keys->n_top, key))
			keys->strays.list = true;
	} else if (keys->depth == 3 && keys->in_images && keys->in_array &&
		   keys->image && keys->image <= 64 &&
		   !key_defined(keys->entry, keys->n_entry, key)) {
		keys->strays.images |= 1ULL << (keys->image - 1);
	}
	return 0;
}

static const struct json_visitor keys_visitor = {
	.open = keys_open,
	.close = keys_close,
	.key = keys_key,
};

static int list_parse(const char *json, size_t len, struct image_list *list,
		      struct list_strays *strays)
{
	char format[sizeof(IMAGE_LIST_FORMAT)] = {};
	struct list_parse parse = { .list = list };
	struct json_array images = { .on_elem = list_add, .ctx = &parse };
	struct json_array permissions = {
		.on_elem = program_permission, .ctx = &parse,
	};
	struct json_map programs = { .on_member = program_add, .ctx = &parse };
	struct json_field permission = {
		.key = "", .type = JSON_T_STRING,
		.dst = parse.permission, .dst_cap = sizeof(parse.permission),
	};
	struct json_field granted = {
		.key = "", .type = JSON_T_ARRAY, .dst = &permissions,
		.sub = &permission, .n_sub = 1,
	};
	struct json_field entry[ENTRY_FIELDS] = {
		[ENTRY_NAME] = {
			.key = "name", .type = JSON_T_STRING,
			.dst = parse.name, .dst_cap = sizeof(parse.name),
		},
		[ENTRY_ROOT_HASH] = {
			.key = "root_hash", .type = JSON_T_STRING,
			.dst = parse.root_hash,
			.dst_cap = sizeof(parse.root_hash),
		},
		[ENTRY_EXTERNAL] = {
			.key = "external", .type = JSON_T_BOOL,
			.dst = &parse.external,
		},
		[ENTRY_PROGRAMS] = {
			.key = "programs", .type = JSON_T_MAP, .dst = &programs,
			.sub = &granted, .n_sub = 1,
		},
	};
	struct json_field fields[] = {
		{
			.key = "format", .type = JSON_T_STRING,
			.dst = format, .dst_cap = sizeof(format),
		},
		{
			.key = "images", .type = JSON_T_ARRAY, .dst = &images,
			.sub = entry, .n_sub = ARRAY_SIZE(entry),
		},
	};
	int ret;

	memset(list, 0, sizeof(*list));
	if (len > IMAGE_LIST_MAX_BYTES)
		return -E2BIG;
	parse.entry = entry;
	ret = json_parse(json, len, fields, ARRAY_SIZE(fields));
	if (ret == -ENOSPC)
		ret = -EINVAL;
	if (!ret && (!fields[0].seen || !fields[1].seen ||
		     strcmp(format, IMAGE_LIST_FORMAT)))
		ret = -EINVAL;
	/* json_parse() reads past a key that no field names: find those. */
	if (!ret) {
		struct list_keys keys = {
			.top = fields, .n_top = ARRAY_SIZE(fields),
			.entry = entry, .n_entry = ARRAY_SIZE(entry),
			.images = fields[1].key,
		};

		ret = json_walk(json, len, &keys_visitor, &keys);
		*strays = keys.strays;
	}
	if (ret)
		memset(list, 0, sizeof(*list));
	return ret;
}

int image_list_parse(const char *json, size_t len, struct image_list *list)
{
	struct list_strays strays = {};
	int ret;

	ret = list_parse(json, len, list, &strays);
	if (!ret && (strays.list || strays.images)) {
		memset(list, 0, sizeof(*list));
		ret = -EINVAL;
	}
	return ret;
}

int image_list_parse_tolerant(const char *json, size_t len,
			      struct image_list *list, struct image_list *left,
			      bool *stray)
{
	struct list_strays strays = {};
	size_t i, kept = 0;
	int ret;

	memset(left, 0, sizeof(*left));
	*stray = false;
	ret = list_parse(json, len, list, &strays);
	if (ret)
		return ret;
	*stray = strays.list;
	/* list_add() took the images in the order of the walk. */
	for (i = 0; i < list->n; i++) {
		if (strays.images & (1ULL << i))
			left->images[left->n++] = list->images[i];
		else
			list->images[kept++] = list->images[i];
	}
	list->n = kept;
	return 0;
}

static bool programs_hold(const struct image_list_entry *image,
			  const struct image_program *program)
{
	size_t i;

	for (i = 0; i < image->n_programs; i++)
		if (!strcmp(image->programs[i].path, program->path))
			return image->programs[i].permissions ==
			       program->permissions;
	return false;
}

/* No path is named twice in an image, so equal counts make this both ways. */
static bool programs_equal(const struct image_list_entry *a,
			   const struct image_list_entry *b)
{
	size_t i;

	if (a->n_programs != b->n_programs)
		return false;
	for (i = 0; i < a->n_programs; i++)
		if (!programs_hold(b, &a->programs[i]))
			return false;
	return true;
}

static bool list_holds(const struct image_list *list,
		       const struct image_list_entry *image)
{
	size_t i;

	for (i = 0; i < list->n; i++)
		if (!strcmp(list->images[i].name, image->name))
			return !memcmp(list->images[i].root_hash,
				       image->root_hash, 32) &&
			       list->images[i].external == image->external &&
			       programs_equal(&list->images[i], image);
	return false;
}

bool image_list_equal(const struct image_list *a, const struct image_list *b)
{
	size_t i;

	if (a->n != b->n)
		return false;
	for (i = 0; i < a->n; i++)
		if (!list_holds(b, &a->images[i]))
			return false;
	return true;
}

int image_list_merge(struct image_list *list, const struct image_list *more,
		     const struct image_list_entry **clash)
{
	size_t i, j;

	for (i = 0; i < more->n; i++) {
		for (j = 0; j < list->n; j++) {
			if (strcmp(list->images[j].name, more->images[i].name) &&
			    memcmp(list->images[j].root_hash,
				   more->images[i].root_hash, 32))
				continue;
			*clash = &more->images[i];
			return -EEXIST;
		}
	}
	if (more->n > IMAGE_PROGRAMS_MAX - list->n)
		return -E2BIG;
	for (i = 0; i < more->n; i++)
		list->images[list->n++] = more->images[i];
	return 0;
}

size_t image_list_take(struct image_list *list, const struct image_list *more,
		       bool external_only,
		       struct image_list_left left[IMAGE_PROGRAMS_MAX])
{
	size_t i, j, n = 0;

	for (i = 0; i < more->n; i++) {
		const struct image_list_entry *image = &more->images[i];
		struct image_list_left why = { .image = image };

		for (j = 0; j < list->n && !why.why; j++) {
			if (!strcmp(list->images[j].name, image->name))
				why.why = IMAGE_LIST_NAME;
			else if (!memcmp(list->images[j].root_hash,
					 image->root_hash, 32))
				why.why = IMAGE_LIST_ROOT;
			if (why.why)
				why.held = &list->images[j];
		}
		if (!why.why && external_only && !image->external)
			why.why = IMAGE_LIST_INTERNAL;
		if (!why.why && list->n == IMAGE_PROGRAMS_MAX)
			why.why = IMAGE_LIST_FULL;
		if (why.why)
			left[n++] = why;
		else
			list->images[list->n++] = *image;
	}
	return n;
}
