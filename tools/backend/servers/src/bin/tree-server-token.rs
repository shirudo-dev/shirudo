// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! tree-server-token -- stand in for the token issuer of the tree
//! service's operator API, for the tests that run a tree-server. It is
//! a test program and is not installed: a deployment takes its tokens
//! from an issuer of its own.
//!
//!   tree-server-token jwks --key=<pem> --kid=<kid>
//!   tree-server-token mint --key=<pem> --kid=<kid> --issuer=<issuer>
//!                          --audience=<audience> --tenant=<tenant>
//!                          --operator=<operator> --ttl=<seconds>
//!
//! `jwks` prints the key set that holds the public half of the key
//! under <kid>, which the policy's tokens.keys_file names. `mint`
//! prints a token signed with the key, issued now and valid for
//! <seconds>, with <operator> as its `sub`. The key is an unencrypted
//! PEM private key, Ed25519 or P-256:
//!
//!   openssl genpkey -algorithm ed25519 -out issuer.pem
//!   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out issuer.pem
//!
//! `mint` checks none of the values, so a test can ask for a token the
//! service refuses.
//!
//! Exit status: 0; 1 when the key cannot be read; 2 for wrong usage.

use std::path::Path;
use std::process::ExitCode;

use backend_servers::clock::system_clock;
use backend_servers::file::read;
use backend_servers::operator;
use backend_servers::operator::SigningKey;
use backend_servers::options::{self, Usage};
use zeroize::Zeroizing;

const USAGE: &str = "usage: tree-server-token jwks --key=<pem> --kid=<kid>
       tree-server-token mint --key=<pem> --kid=<kid> --issuer=<issuer> --audience=<audience> \
--tenant=<tenant> --operator=<operator> --ttl=<seconds>";

/// What a command line asks for, with the key still to be read.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Jwks {
        key: String,
        kid: String,
    },
    Mint {
        key: String,
        kid: String,
        issuer: String,
        audience: String,
        tenant: String,
        operator: String,
        ttl: u64,
    },
}

fn parse_command(args: &[String]) -> Result<Command, Usage> {
    let Some((command, rest)) = args.split_first() else {
        return Err(Usage::Wrong("no command".into()));
    };
    match command.as_str() {
        "--help" | "-h" => Err(Usage::Help),
        "jwks" => {
            let mut given = options::parse(rest, &["--key", "--kid"])?;
            Ok(Command::Jwks {
                key: given.need("--key")?,
                kid: given.need("--kid")?,
            })
        }
        "mint" => {
            let names = [
                "--key",
                "--kid",
                "--issuer",
                "--audience",
                "--tenant",
                "--operator",
                "--ttl",
            ];
            let mut given = options::parse(rest, &names)?;
            let ttl = given.need("--ttl")?;
            Ok(Command::Mint {
                key: given.need("--key")?,
                kid: given.need("--kid")?,
                issuer: given.need("--issuer")?,
                audience: given.need("--audience")?,
                tenant: given.need("--tenant")?,
                operator: given.need("--operator")?,
                ttl: ttl.parse().map_err(|_| {
                    Usage::Wrong(format!("--ttl: '{ttl}' is not a number of seconds"))
                })?,
            })
        }
        other => Err(Usage::Wrong(format!("unknown command '{other}'"))),
    }
}

fn read_key(path: &str) -> Result<SigningKey, String> {
    let pem = Zeroizing::new(read(Path::new(path), 1 << 20)?);
    SigningKey::from_pem(&pem).map_err(|e| format!("{path}: {e}"))
}

fn run(command: Command) -> Result<String, String> {
    match command {
        Command::Jwks { key, kid } => Ok(operator::jwks(&[(&kid, &read_key(&key)?)])),
        Command::Mint {
            key,
            kid,
            issuer,
            audience,
            tenant,
            operator,
            ttl,
        } => {
            let now = system_clock()();
            let claims = operator::claims(&issuer, &audience, &tenant, &operator, now, ttl);
            Ok(read_key(&key)?.token(&kid, &claims))
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse_command(&args) {
        Ok(command) => command,
        Err(Usage::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(Usage::Wrong(why)) => {
            eprintln!("tree-server-token: {why}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(command) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("tree-server-token: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use backend_servers::operator::Tokens;
    use backend_servers::operator::{Keys, Verifier};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    const MINT: [&str; 8] = [
        "mint",
        "--key=issuer.pem",
        "--kid=test",
        "--issuer=https://issuer.test",
        "--audience=shirudo-tree",
        "--tenant=acme",
        "--operator=alice",
        "--ttl=600",
    ];

    #[test]
    fn the_documented_usage_parses() {
        assert_eq!(
            parse_command(&args(&["jwks", "--key=issuer.pem", "--kid", "test"])).ok(),
            Some(Command::Jwks {
                key: "issuer.pem".into(),
                kid: "test".into()
            })
        );
        let Some(Command::Mint { tenant, ttl, .. }) = parse_command(&args(&MINT)).ok() else {
            panic!("not a mint");
        };
        assert_eq!((tenant.as_str(), ttl), ("acme", 600));
    }

    #[test]
    fn wrong_usage() {
        for bad in [
            &[][..],
            &["sign"],
            &["jwks"],
            &["jwks", "--key=k"],
            &["jwks", "--key=k", "--kid=a", "--ttl=5"],
            &["--key=k", "jwks"],
        ] {
            assert!(
                matches!(parse_command(&args(bad)), Err(Usage::Wrong(_))),
                "{bad:?}"
            );
        }
        for n in 1..MINT.len() {
            let mut missing = MINT.to_vec();
            missing.remove(n);
            assert!(matches!(
                parse_command(&args(&missing)),
                Err(Usage::Wrong(_))
            ));
        }
        let mut odd = MINT.to_vec();
        odd[7] = "--ttl=soon";
        assert!(matches!(parse_command(&args(&odd)), Err(Usage::Wrong(_))));
        assert!(matches!(
            parse_command(&args(&["--help"])),
            Err(Usage::Help)
        ));
        assert!(matches!(
            parse_command(&args(&["mint", "-h"])),
            Err(Usage::Help)
        ));
    }

    #[test]
    fn what_it_mints_the_service_accepts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("issuer.pem");
        std::fs::write(&path, operator::p256_pem().unwrap()).unwrap();
        let key = path.display().to_string();

        let jwks = run(Command::Jwks {
            key: key.clone(),
            kid: "test".into(),
        })
        .unwrap();
        let tokens = Tokens {
            issuer: "https://issuer.test".into(),
            audience: "shirudo-tree".into(),
            keys_file: Some("/unused".into()),
            keys_url: None,
            keys_ca_file: None,
            keys_refresh_s: 300,
            max_lifetime_s: 3600,
            leeway_s: 60,
            operator_claim: "sub".into(),
            tenant_from: Default::default(),
        };
        let verifier = Verifier::new(&tokens, Keys::parse(jwks.as_bytes()).unwrap());
        let token = run(Command::Mint {
            key: key.clone(),
            kid: "test".into(),
            issuer: tokens.issuer.clone(),
            audience: tokens.audience.clone(),
            tenant: "acme".into(),
            operator: "alice".into(),
            ttl: 600,
        })
        .unwrap();
        let caller = verifier.verify(&token, system_clock()()).unwrap();
        assert_eq!(
            (caller.tenant.as_str(), caller.operator.as_str()),
            ("acme", "alice")
        );

        std::fs::write(&path, "not a key").unwrap();
        assert!(
            run(Command::Jwks {
                key,
                kid: "test".into()
            })
            .is_err()
        );
        assert!(
            run(Command::Jwks {
                key: "/nonexistent/issuer.pem".into(),
                kid: "test".into()
            })
            .is_err()
        );
    }
}
