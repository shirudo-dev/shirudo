# java-sql-inj

The `java-sql-inj` package installs the `java-sql-inj` Java upatch: a
Byte Buddy shield that instruments every JDBC `Statement` and blocks an
`execute`, `executeQuery` or `executeUpdate` whose SQL carries a
structural SQL injection, a quote that ends a literal before a comment
or a tautology such as `OR 1=1`. A blocked statement throws a
`SecurityException` in the application before it reaches the database.

The package also ships `vulnerable-app.jar`, a small application that
concatenates its argument into a query against an in-memory H2
database, and `sql_inj_vuln`, which runs it with the options the
loaded Java upatches set.

The `java-agent` upatch of `upatches/java-agent` runs the shield, and a
target runs no Java shield without it. The agent reaches the JVMs that
a systemd user manager starts after it is loaded, through the
`JAVA_TOOL_OPTIONS` of `/run/environment.d/shirudo.conf`, and the JVMs
already running, which each load and unload has load the agent again.
Root can start a JVM without it. It is a mitigation inside the
application, not a boundary against root; see
`Documentation/upatches/write/java-agents.rst`.

Byte Buddy copies a call of the shield's `ShirudoHooks` slot into the
start of each of those methods; the slot holds the check while the
shield is installed and a no-op after. The shield retransforms the
`Statement` classes a running JVM has loaded already, so an attach
covers the driver of a JVM that ran queries before it. An unload resets
Byte Buddy's transformer, which retransforms those classes back.

The shield is built for Java 11, and its manifest says so with
`Shirudo-Shield-Affects: 11..`: on a Java 8 JVM the agent skips it and
prints that it did, so such a JVM is not protected.

## Build

The build needs a JDK of release 11 or newer, `upatches/java-agent`
beside the package, whose shield API and `ShirudoHooks` the shield
compiles against and leaves out of its jar, and the Byte Buddy jar that
`libs.sha256` pins. `fetch-libs.sh` takes it from Maven Central, or from
Google's mirror of it when Central refuses, and refuses a file whose
SHA-256 differs. The application needs Maven, which fetches H2 on first
use:

```sh
upatches/java-sql-inj/fetch-libs.sh
upatches/java-sql-inj/build.sh --jar-only
upatches/java-sql-inj/build.sh 0.1.0 --keys-dir <keys>
```

The second command writes `java-sql-inj.jar`, with Byte Buddy inside
it, and needs no Maven. The third builds the application and the
package, `java-sql-inj-0.1.0.bee`, into the current directory.

## Test

`test/run-tests.sh` attaches the shield, through `java-agent`, to JVMs
that run a stand-in for a JDBC driver, and needs no database:

```sh
upatches/java-agent/build.sh --jar-only
upatches/java-sql-inj/test/run-tests.sh
```

It checks that a driver loaded before the attach blocks an injected
query. It also checks what happens with a `Statement` class the shield
cannot rewrite, such as one with a method at the JVM's size limit. When
the class is loaded already, the shield is not installed, the driver
goes back to its own code and the load counts the JVM as not reached.
When the class loads later, the shield names it on stderr, stays in the
other classes and still counts as installed.

## Try it on a target

Install `java-agent` and the package, then run the application from the
package directory, once with the default request, which is blocked, and
once with a benign one, which runs:

```sh
sudo shirudo bpm install <repository>/java-agent
sudo shirudo bpm install <repository>/java-sql-inj
sql_inj_vuln
sql_inj_vuln admin
```

The blocked run prints:

```text
[RASP ALERT] SQL Injection Attempt Detected: SELECT * FROM users WHERE username = 'admin' OR 1=1'
[App] RASP safely aborted execution: Request blocked by RASP: Malicious SQL patterns detected.
```

`sudo shirudo bpm uninstall java-sql-inj` removes the shield, from the
JVMs that run too.

On JDK 25.0.5.1 and H2 2.3.232, a JVM that started with the shield had
an injected query blocked, ran it after the agent took the shield out,
and blocked it again once the agent installed the shield again. A JVM
that started without the agent ran the query, and blocked it after an
attach installed the shield. The package was not run on the test VM.
