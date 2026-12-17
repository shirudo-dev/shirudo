# ci-sandbox

The `ci-sandbox` package installs the `ci-sandbox` upatch, which puts
the jobs of a CI runner in a sandbox. A job runs what everyone who can
push to its repository wrote, a workflow or a test, and runs it with the
secrets its CI service hands it, on a machine that keeps secrets of its
own. A sandbox restricts every task that executed one of its files, and
the tasks those start, in five things:

- where it connects and sends: the networks and ports it names;
- which Unix sockets it connects and sends to: those of its own job
  and those it names;
- which files it opens: none labeled as one of its secrets;
- which programs it starts with a variable its sandbox lists: those
  bound to the variable;
- which tasks it reads and signals: those of its own job, and it reads
  none that holds a listed variable it does not hold.

The package ships three sandboxes with the same rules: `ci-job`, for
the worker of a GitHub Actions runner installed in
`/opt/actions-runner`, `gitlab-job`, for the shell that runs each stage
of a GitLab job ("Set up a GitLab runner"), and `gitea-job`, for a
Gitea runner itself ("Set up a Gitea runner"). Their jobs reach a proxy
on the runner and what they start themselves on the loopback device,
and they open neither the files of `/etc/ci-secrets` nor the runner's
own credentials. They list no variable, since the names are those of
your secrets. Replace their paths and rules with those of your runner.

The sandbox does not keep an attacker's code out of a job. It keeps
that code from sending what the job holds to a host of the attacker's,
from reading a key the runner signs releases with, and from reading the
memory of the processes around the job. A secret the CI service puts in
the environment of a job is still the job's to print, and the job log
goes to the CI service: keep the keys that matter out of the job, as
"Set up a runner" says, and see "Limits".

A sandbox restricts and never grants: a task in it keeps every limit it
had. It is no boundary against root, inside the sandbox or outside it.

## Define a sandbox

A sandbox has two parts. The `Beefile` gives it a name, a policy bit and
the executables that put a task in it, as a `[[upatches.policy]]` table
(see `Documentation/reference/formats/beefile.rst`), and gives its
secrets, and the programs it binds a variable to, a name, a bit and
their paths the same way:

```toml
[[upatches.policy]]
id = "ci-job"
bit = 0x100
paths = ["/opt/actions-runner/bin/Runner.Worker"]

[[upatches.policy]]
id = "ci-secrets"
bit = 0x200
paths = ["/etc/ci-secrets/*"]

[[upatches.policy]]
id = "ci-signer"
bit = 0x1000
paths = ["/opt/ci/bin/sign-release"]
```

`sandbox.toml` gives the rules of the sandbox of that name:

```toml
[networks]
loopback = ["127.0.0.0/8", "::1/128"]

[sandbox.ci-job]
network = [
	{ to = ["127.0.0.1/32"], ports = [3128] },
	{ to = ["@loopback"], ports = ["1024-65535"] },
]
unix = ["/run/sign-agent/agent.sock"]
secrets = ["ci-secrets"]
environment = { RELEASE_TOKEN = ["ci-signer"] }
```

| Key | Without it | With it |
|---|---|---|
| `network` | The task connects anywhere. | It connects and sends only to the peers listed. An entry is a table: `to` lists networks, IPv4 or IPv6 in CIDR form, or `@<name>` for a list of `[networks]`, and `ports` lists ports and `"<first>-<last>"` ranges. An entry without `ports` covers every port. An IPv4 network also covers its IPv4-mapped IPv6 form. `network = []` allows no IP peer. |
| `unix` | The task connects to any Unix socket. | It connects and sends only to the Unix sockets that tasks of its own job created, and to those bound to an address listed: an absolute path, as the server bound it, or `@<name>` for an abstract address. `unix = []` allows its own alone. |
| `secrets` | The task opens what its user may. | It opens no file labeled with one of the policy IDs listed, each a `[[upatches.policy]]` table of the Beefile, under any name the file has. |
| `environment` | The task starts a program with any variable. | It starts a program with a variable named here in its environment only if the file it executes carries one of the policy IDs listed for the variable, each a `[[upatches.policy]]` table of the Beefile, and `execve()` fails with `EACCES` otherwise. A name is a letter or an underscore, then letters, digits and underscores, at most 63 bytes. `NAME = []` binds the variable to no program. |

A task with a `network` rule creates TCP and UDP sockets of IPv4 and
IPv6, and Unix and netlink sockets. It creates no other socket, with
`CAP_NET_RAW` or without: no raw or packet socket, and none of another
protocol or family. A packet socket hands its frames to the device
below IP, where the check that follows does not run. The kernel also
checks every packet that one of its sockets sends, and drops it unless
its destination is in a network the sandbox lists. That second check
holds where the address of `connect()` is not where the packet goes: a
socket with an IPv6 routing header, which a task sets without any
privilege, sends to the first address of the header.

With `unix = []` a task reaches neither the journal's socket nor a name
service daemon or a message bus. List the sockets a job needs, and none
of a service that acts for its clients.

A task starts a job when it enters a sandbox, at the `execve()` of a
file that gives it the sandbox's bit, and every task it starts is in
that job: for `ci-job`, each start of the worker is a job of the
runner. A task in a sandbox does not read the memory, the environment
or the descriptors of a task outside its job, by `/proc/<pid>/mem`,
`/proc/<pid>/environ`, `/proc/<pid>/fd`, `process_vm_readv()` or
`ptrace()`, and does not send it a signal with `kill()`. Among the tasks
of its own job it does all of that, but reads no task that holds a
variable of an `environment` table that it does not hold itself. A
process that one job leaves running stays under the job's rules, reads
nothing of the jobs after it and reaches none of their Unix sockets.

The package holds up to 32 sandboxes with `secrets`, 128 network rules,
one for each network and port range of an entry, 32 Unix socket
addresses of at most 107 bytes, and 32 variable names, where a name
bound to other programs in two sandboxes counts twice. Once a sandbox
lists a variable, `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`,
`BASH_ENV` and the `BASH_FUNC_` prefix take five of the 32. A task in
two sandboxes, one that executed files of both, is held to the rules of
each.

`gen_policy.py` turns `sandbox.toml` into the `sandbox_policy` variable
of the upatch when `shirudo bpm build` runs. It fails the build for a
sandbox, a secret or a program the Beefile declares no policy for, for
a sandbox that names its own files as secrets, for a loader variable in
an `environment` table, and for a network, a port, an address, a
variable name, a key or a table it cannot read. Read back what a build
holds with:

```sh
shirudo bpm info data ci-sandbox-<version>.bee upatches/ci-sandbox.upatch
```

## How the environment rule works

A program gets its environment once, when `execve()` starts it, and
from then on the variables are plain memory of its process. So the
upatch checks twice: when a program starts, and when another task reads
one.

When a task in a sandbox that lists a variable starts a program, the
kernel first copies the new program's arguments and environment into
its new memory. Before the program runs, the upatch reads that copy in
`bprm_creds_for_exec` and compares each variable's name with the names
its sandbox lists. With `RELEASE_TOKEN = ["ci-signer"]`:

```
 a step runs   RELEASE_TOKEN=abc123 python3 evil.py
                          |
                          v
          +-------------------------------+
          | the upatch reads the names    |
          |   PATH=...   HOME=...         |
          |   RELEASE_TOKEN=...   listed  |
          +-------------------------------+
                          |
            does python3 carry ci-signer?
               |                     |
              yes                    no
               |                     |
           it starts       execve() fails with EACCES:
                           python3 never starts, and
                           the step keeps running
```

The label of the file named in `execve()` decides. A script counts by
its own label, whatever its interpreter, and `python3 sign.py` by the
label of `python3`. A bound program still starts with none of
`LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `BASH_ENV` and the
variables whose names start with `BASH_FUNC_` beside a listed variable,
since the dynamic loader and bash run code that these name inside the
program. `execve()` fails with `E2BIG` when the upatch cannot read the
arguments and the environment in 65,536 reads of up to 255 bytes, one
or more for each string.

A task holds the listed variables that its last `execve()` brought, and
a task it forks holds the same until it executes a program of its own.
The task that started the job holds every variable its sandbox lists,
because the CI service handed it all the secrets of the job. A task in
the sandbox reads no task that holds a variable it does not hold
itself, in none of the ways the process rule covers. In a job whose
sign step gets the token and whose test step runs the attacker's code:

```
 Runner.Worker                  holds RELEASE_TOKEN, started the job
  |
  +- step "test": bash          holds nothing
  |   \- evil.py                holds nothing
  |        reads Runner.Worker  EACCES
  |        reads sign-release   EACCES
  |
  \- step "sign": bash          holds RELEASE_TOKEN, bash bound too
      \- sign-release           holds RELEASE_TOKEN
```

The test step never sees the token. It is not in the step's
environment, and the worker and the signer, which hold it, are out of
its reach. The worker reads every task of its job. "Limits" lists what
the rule does not stop.

## Set up a runner

The rules hold for a job only on a runner that gives the job no way
around them:

1. Install the runner so that a job cannot change it. The worker, the
   programs and the configuration the runner's service reads, and every
   directory on the way to them belong to root, and the runner does not
   update itself. A file that replaces a labeled one carries no label,
   so a job that replaced the worker would start the next job outside
   the sandbox.
2. Run the runner and its jobs as a user without privileges, with
   `NoNewPrivileges=yes` in the unit and no `sudo`. Root in a sandbox
   changes routes, adds a tunnel and reads a disk.
3. Leave the job's user nothing that runs its files later, outside the
   sandbox: no crontab, no user manager that lingers, no login that
   reads a shell profile. The sandbox does not restrict what a job
   writes.
4. Give a job one way out, a proxy that forwards only to the hosts you
   list, and name the proxy by address in the job's environment. A job
   then needs no resolver.
5. Keep the keys that matter out of the job. Put a signing key in a
   file of a `secrets` policy and have an agent sign with it, one that
   the service manager starts and not the job. List the agent's socket
   under `unix`. The job gets its signatures and never the key, so the
   key leaves neither over the network nor in the job log. The agent
   signs for whatever code a job runs, so have it check what it signs.
   A secret that a step needs in its environment goes in an
   `environment` table, bound to the program that uses it, and in the
   environment of that step alone.
6. Leave no service within the rules that acts for its clients: a
   container engine or a message bus on a Unix socket listed, an SSH
   server, a mail relay or a second proxy on a loopback port allowed.
7. Run each job on a runner of its own. Register the runner with
   `--ephemeral`, so that it takes one job, and start the next runner
   on a new machine, VM or container. Give the jobs that sign releases
   runners that no other workflow can ask for.
8. On a GitHub runner, let only the workflows you list run, with the
   gate that "Gate jobs on your runner by workflow" sets up.

## Set up a GitLab runner

GitLab runs a job as stages, from fetching the sources through the
script and `after_script` to the upload of the artifacts, and hands each
stage's script to a shell. The `gitlab-job` sandbox labels a copy of
bash that only jobs run, and a custom executor runs every stage in it.
Steps 3 to 6 of "Set up a runner" hold here too, and these take the
place of the others:

1. Create a user that runs the jobs and nothing else, and the
   directories of its builds and caches. Run the signing agent and every
   other service as another user, since the cleanup after each job kills
   every process of this one.

   ```sh
   useradd --system --create-home --shell /usr/sbin/nologin gitlab-job
   install -d -o gitlab-job -g gitlab-job -m 0700 /home/gitlab-job/builds /home/gitlab-job/cache
   ```

2. Install the shell that the Beefile labels and the two scripts of
   this package, owned by root:

   ```sh
   install -d -m 0755 /opt/gitlab-ci/bin
   install -m 0755 /usr/bin/bash /opt/gitlab-ci/bin/bash
   install -m 0755 gitlab-run-exec.sh gitlab-cleanup-exec.sh /opt/gitlab-ci/
   ```

3. Register the runner with the custom executor, run its service as
   root, and set in `/etc/gitlab-runner/config.toml`:

   ```toml
   concurrent = 1

   [[runners]]
     executor = "custom"
     shell = "bash"
     builds_dir = "/home/gitlab-job/builds"
     cache_dir = "/home/gitlab-job/cache"
     environment = ["HTTPS_PROXY=http://127.0.0.1:3128", "https_proxy=http://127.0.0.1:3128"]
     [runners.custom]
       run_exec = "/opt/gitlab-ci/gitlab-run-exec.sh"
       run_args = ["gitlab-job", "/opt/gitlab-ci/bin/bash"]
       cleanup_exec = "/opt/gitlab-ci/gitlab-cleanup-exec.sh"
       cleanup_args = ["gitlab-job"]
   ```

   `gitlab-run-exec.sh` runs each stage as `gitlab-job`, without new
   privileges and with none of the runner's environment, in the labeled
   shell. It starts the shell as no login shell, so no profile that a
   job wrote runs in a later one. GitLab runs `gitlab-cleanup-exec.sh`
   after every job, a failed one too, and it kills every process of
   `gitlab-job`. GitLab Runner itself stops the processes of a stage
   only when the job times out or is canceled. With `concurrent = 1`
   the runner takes one job at a time, since the cleanup would kill
   those of another job too. The proxy forwards to the GitLab instance
   and to the storage of the cache.

4. Load the upatch once these files exist. The load labels
   `/opt/gitlab-ci/bin/bash` and `/etc/gitlab-runner/config.toml`.
   GitLab Runner writes `config.toml` in place, so the label stays when
   it saves a new token. An editor that writes a new file in its place
   leaves it without the label until the upatch is loaded again.

## Set up a Gitea runner

Gitea's runner, `gitea-runner` (`act_runner` before v6.0.0), starts
the steps of a job as its own children when the job asks for a label
of its host mode, and executes no worker for each job. The `gitea-job`
sandbox labels the runner itself, so the runner and every job it
starts are one job of the sandbox, and a job reads the runner's token
("Limits"). The seven steps of "Set up a runner" hold here too, step 7
most of all: a runner registered with `--ephemeral` gets one job, and
its token fetches none after it. These come on top:

1. Create a user that runs the runner and its jobs and nothing else:

   ```sh
   useradd --system --create-home --shell /usr/sbin/nologin gitea-job
   ```

2. Install `gitea-runner` v6.0.0 or later where the Beefile labels it,
   and its configuration, owned by root. Earlier releases connect to
   the instance directly, ignoring `HTTPS_PROXY`, and the rules refuse
   that connection.

   ```sh
   install -d -m 0755 /opt/gitea-ci/bin /etc/gitea-runner
   install -m 0755 gitea-runner /opt/gitea-ci/bin/gitea-runner
   install -m 0644 config.yaml /etc/gitea-runner/config.yaml
   ```

   with this in `config.yaml`:

   ```yaml
   runner:
     file: /etc/gitea-runner/.runner
     capacity: 1
   cache:
     host: 127.0.0.1
   ```

   The runner serves the cache of `actions/cache` itself. Without
   `cache.host` it hands its jobs the address of the machine's outbound
   interface for the cache, and the rules allow only the loopback.

3. Load the upatch, which labels the runner, before the runner's
   service first starts. A runner that was running at the load has not
   executed the labeled file since, and it and its jobs stay outside the
   sandbox until its service restarts.

4. Register the runner as root, through the proxy, with labels of the
   host mode alone, such as `ubuntu-latest:host`, so that no job runs
   in a container, and with `--ephemeral`:

   ```sh
   umask 027
   HTTPS_PROXY=http://127.0.0.1:3128 /opt/gitea-ci/bin/gitea-runner register \
   	--no-interactive --ephemeral --config /etc/gitea-runner/config.yaml \
   	--instance https://<instance> --token-file /root/gitea-token \
   	--labels ubuntu-latest:host
   chgrp gitea-job /etc/gitea-runner/.runner
   ```

   `--token-file` keeps the registration token out of the command line,
   which every task can read. Whoever holds that token registers
   runners of their own and gets the jobs of the repositories it
   covers, so remove the file once the runner is registered. If the
   command logs `cannot register new runner as ephemeral`, the instance
   made a runner whose token outlives its job. Gitea 1.25.3 gives an
   ephemeral runner one job and deletes the runner once the job ends.

5. Run the runner from a unit:

   ```ini
   [Service]
   User=gitea-job
   NoNewPrivileges=yes
   Environment=HTTPS_PROXY=http://127.0.0.1:3128 https_proxy=http://127.0.0.1:3128
   ExecStart=/opt/gitea-ci/bin/gitea-runner daemon --config /etc/gitea-runner/config.yaml
   ```

   The runner reaches the instance and clones the actions a job uses
   through the proxy. It hands its whole environment to each job, so
   the unit holds no secret. An ephemeral runner exits after its job:
   start the next one on a new machine, VM or container, as step 7 of
   "Set up a runner" says.

## Build and publish

Build in a directory that holds shirudo's BPF headers and a `vmlinux.h`
(see `Documentation/start/guides/publish-package.rst`):

```sh
shirudo bpm build upatches/ci-sandbox --version 1.0.0 --keys-dir <keys>
shirudo bpm push ci-sandbox-1.0.0.bee oci://<registry>/<namespace>/ci-sandbox --keys-dir <keys>
shirudo bpm tree append ci-sandbox-1.0.0.bee oci://<registry>/<tree> --keys-dir <keys>
```

The Beefile has a tree entry whose selector takes the nodes labeled
`role=ci-runner`, so a node that syncs the tree loads the upatch only
when its signed config image gives it that label. `tools/put-shields`,
and `make shields` with it, publishes the package with the other
shields of `upatches/`.

`--rodata-input sandbox=<file>` builds with other rules for the
policies of the Beefile, and `shirudo bpm config update` signs new rules
into a package already built, without compiling it again.

## What a load does

The load labels each path of the Beefile that exists on the target with
its policy bit, in the `security.bpf.shirudo.policy` xattr. shirudo
gives a task the bits of every file it executes, and its children
inherit them, so a task enters a sandbox at its next `execve()` of a
labeled file. An unload leaves the labels, which restrict nothing once
the upatch is gone.

A refused call fails with `EACCES`, an open included when the label of
its file cannot be read. A datagram the kernel drops as it leaves fails
its `sendto()` with `EPERM`, and a TCP connection whose packets it
drops gets no answer.

## Limits

- The sandbox is for a runner you host and run as a shirudo target. A
  runner that the CI service hosts is no target and loads no upatch.
- It does not keep an attacker's code out of a job, and does nothing
  about how the code got there. Who may change a workflow or start a
  job is for the CI service to restrict.
- What a job holds leaves with what the job may send. The job log and
  the artifacts go to the CI service, and a job can print there, in any
  encoding, a secret of its environment or of a file it may open. Only
  a secret the job cannot read stays on the runner.
- An agent that signs for a job signs for an attacker's code in that
  job too. The key stays on the runner, a signature made with it does
  not. What the agent signs, and for which job, is the agent's to
  check, and the package ships no agent.
- The program that starts a job is in the sandbox with the job's steps,
  and holds whatever the CI service handed it for the job, a secret that
  no step was given included. Unless its sandbox lists a variable, every
  task of the job reads its memory.
- Only what the labeled executable starts is in the sandbox. What a
  service outside it starts for a job, as a container engine starts a
  container, runs outside. The rules shipped list the socket of no such
  service, so a job that needs one fails.
- A peer the rules allow passes on what a job sends it. A proxy that
  forwards to any host is a way out, and so is a resolver, which
  carries data in the names a job asks it for. A CI service that hosts
  the repositories of others is one too: at the hosts a job needs for
  its own repository, it writes to one of the attacker's as well.
- The sandbox does not restrict what a task writes. A file that a
  program outside the sandbox later executes or reads as its
  configuration takes the job's code out of the sandbox.
- A process that a job leaves running outlives the job on a runner
  that takes more than one. The runner ends the processes whose
  environment holds the job's `RUNNER_TRACKING_ID`, and a step that
  starts a process with another value keeps it alive. That process
  stays in the sandbox and in its job, so it reads neither the memory
  nor the environment of a later job and reaches none of its Unix
  sockets. It still reads the command lines of the later job's
  processes, which `/proc` shows every task, reads the files of the
  later job, which can hold credentials, writes files that a later job
  reads or runs, connects to what a later job serves on the loopback
  ports allowed, and asks the agent for signatures for as long as the
  agent accepts it. Step 7 of "Set up a runner" ends it with its
  machine, and on a GitLab runner `gitlab-cleanup-exec.sh` ends it with
  its job.
- `gitlab-cleanup-exec.sh` kills every process of the job's user, those
  of a second job and of a service that runs as that user included. It
  removes no file, so the home directory of the job's user,
  `builds_dir` and `cache_dir` keep what one job writes, for the jobs
  after it to read and to run.
- Root is not held by it. Root in a sandbox sends a packet for an
  allowed address somewhere else, with a route or a tunnel, and reads a
  labeled file from its disk. Root outside starts a task from an
  unlabeled file, which is in no sandbox.
- The sandbox limits no CPU time, memory, number of processes or disk
  space. A job that uses them up starves the agent and the runner as
  well, so set those limits on the runner's service.
- A path that does not exist at the load is not labeled, and a file
  that replaces a labeled one, as an upgrade does, is a new file without
  the label, whether a path or a pattern named it. Load the upatch
  again after the runner is installed or upgraded, and after a key is
  replaced.
- A job that runs during the load stays outside the sandbox: a task
  enters it when it executes a labeled file, not before. A task that
  got a sandbox's bit before the load, from a label an earlier load
  left, is in no job of its own: all such tasks count as one job. A
  task holds no variable until it executes a program after the load.
- The rules cover what a task does itself. A descriptor or a socket
  that was open before the task entered the sandbox, or that a process
  outside passes to it, works as before.
- A task in the sandbox may listen. A peer outside the networks listed
  gets no answer from its listener, and a port that nothing listens on
  refuses the connection, so whoever reaches the runner can tell the
  two apart. Filter what comes in at the runner.
- The check of a packet that leaves compares its address, not its port.
- The process rule covers reading a task and `kill()`. A task in the
  sandbox can still disturb a task of its user outside it, by lowering
  its resource limits or by having the kernel signal it for a
  descriptor, with `fcntl(F_SETOWN)`.
- Tasks in and out of the sandbox that share a user still share that
  user's files, shared memory and kernel keyrings, and the command line
  of every task is readable in `/proc/<pid>/cmdline`.
- An `environment` table binds a variable to the programs that start
  with it, not to what they run. A variable bound to an interpreter
  reaches every script that the interpreter runs, a file of the
  repository included. A `run:` step of GitHub Actions or Gitea is a
  bash script that starts with the variables of the step's `env:`, so
  bash has to be bound to them, and every program the step starts
  besides the bound ones fails with `EACCES`. Give such a variable to a
  step that runs the bound program alone.
- Variables besides those refused make a program run code that they
  name, `PYTHONPATH`, `NODE_OPTIONS`, `PERL5OPT` and `JAVA_TOOL_OPTIONS`
  among them. A step of GitHub Actions or Gitea sets variables for the
  steps after it with a line in `$GITHUB_ENV`, `PYTHONPATH` among them.
  Bind a variable only to programs that read none of them.
- The upatch knows the names of the variables, not their values, which
  the CI service hands each job. A workflow that gives a secret another
  name (`OTHER: ${{ secrets.RELEASE_TOKEN }}`) hands it to any program.
  The table holds against code that a trusted workflow runs, not
  against a workflow that the attacker wrote.
- The table covers the environment that `execve()` passes. A secret on
  a command line, which `/proc/<pid>/cmdline` shows to every task, in
  a file that a step writes, `$GITHUB_ENV` included, or in a pipe is
  outside it. A bound program can pass the value on in any of these
  ways; only what it starts with the variable has to be bound too.
- A task that holds a variable keeps from the tasks of its job that do
  not hold it what `ptrace_access_check` guards: its memory, its
  environment and its descriptors. They still read its command line and
  the files it writes, signal it and connect to its sockets.
- A variable that a job hands a VM it starts, on its command line or in
  a file, is the guest's. The guest runs a kernel of its own, which the
  upatch does not reach, and no rule holds for the tasks in it. The
  rules hold for the VM's process on the runner, for what it connects
  to and which files it opens.
- Of the sandboxes shipped, `gitea-job` alone has run jobs of the
  runner it names: those of Gitea 1.25.3 on `act_runner` 0.6.1 in host
  mode, on x86-64, with a rule for the instance's address in place of
  the proxy. "Set up a Gitea runner" as written, with v6 of the runner,
  the proxy, `--ephemeral` and the cache address, has not run. The tests
  of the package stand in for a runner with an executable under a
  labeled name, on x86-64 alone, and run `gitlab-run-exec.sh` with
  scripts of their own, not those of a GitLab instance. Try the rules
  on a runner of yours before you rely on them.
- Each stage of a GitLab job executes the labeled shell anew and is a
  job of its own. A process that the script stage starts, an SSH agent
  for one, is out of reach of `after_script`; `before_script` and
  `script` run in one stage. A process that an earlier stage leaves
  runs until the cleanup after the job, and reads the files that the
  later stages write.
- GitLab hands every variable of a job to every command of its stages,
  so a variable that `gitlab-job` lists fails each command not bound to
  it. List only variables that the job's commands do not need.
- A Gitea runner and its jobs are one job of the sandbox, since each
  job is a child of the labeled runner and executes no labeled file of
  its own. A job reads `.runner`, which the runner opens itself, and
  the runner's memory and environment unless `gitea-job` lists a
  variable. The token in that file
  fetches the next jobs for the runner's labels, from every repository
  that may use the runner, with their secrets, and a job can print it
  to its log. Gitea gives a runner registered with `--ephemeral` one job
  and deletes it once that job ends, which leaves the token nothing to
  fetch. A job also reads a job beside it, with `capacity` above 1, and
  a process that an earlier job left. The `secrets` rule still holds
  between them.
- Of Gitea's runner modes, the sandbox takes the host mode. A job with
  a label of the Docker mode runs in a container that the container
  engine starts, outside the sandbox.
- Of GitLab's executors, the sandbox takes the custom one, set up as
  "Set up a GitLab runner" says. The shell executor runs the `bash` it
  finds by the runner's `PATH`, as the runner's own user, and with
  `--user` runs the system's `/bin/bash` through `su`, which the
  Beefile does not label. The Docker and Kubernetes executors run a job
  in a container that the container engine starts, outside the
  sandbox.

## Stolen HashiCorp release keys

A report published on December 7, 2026 describes how two accounts
pushed branches with workflows to twelve of HashiCorp's repositories,
and opened pull requests in two of them so that the repositories' own
test jobs would run test files of theirs. The jobs took what the CI
service had given them: release keys, the credentials of a signing
service, and keys and tokens for registries and clouds.

https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk

The workflow the report quotes asks for a runner of the CI service
(`runs-on: ubuntu-latest`), and the report says that the jobs aimed at
self-hosted runners were cancelled. A runner of the CI service loads no
upatch, so the sandbox would have changed nothing for the jobs that
ran. The same jobs on a runner of yours, set up as "Set up a runner"
says, fare as follows.

These steps fail, the last two because the proxy does not forward to
their hosts:

- A step posts the job's secrets, its token and the identity tokens it
  minted to an address on the internet, on ports 8443 and 18739. That
  address is in no network of the sandbox, so `connect()` fails with
  `EACCES` on every port.
- Test files collect the environment and the credential files that the
  repository's test job wrote under `_temp` when the test binary
  starts, and post them. The test binary is in the sandbox like
  everything a job starts, and its `connect()` fails the same way. It
  still reads the environment and those files, which are the job's own.
- Steps post secrets to tunnel and webhook hosts by name. A job in the
  sandbox reaches no resolver, and no host but the proxy.
- Steps log in to a Vault that serves the CI, with a minted token, to
  read the secrets kept there for other repositories. The report says
  that this Vault refused connections from runners of the CI service.
  A runner in your network may be one it accepts, and a job in the
  sandbox reaches it only where the rules or the proxy let it.

These steps go through:

- Steps print secrets to the job log in base64 or hex, which the CI
  service does not mask, and another stores them in an artifact. The
  log and the artifacts go to the CI service, which a job cannot do
  without.
- A step mints identity tokens for the audiences of three clouds and of
  that Vault. The CI service issues them to a job whose workflow has
  the permission, in a sandbox or not. The job cannot post them to the
  attacker, but it can print them, and it can use them at every host
  the proxy forwards to.
- A hosting service built a branch that sent the environment of its
  build to a webhook host. No runner took part in that.

So the sandbox alone would not have kept these secrets on a runner.
They were secrets of the repositories, which the CI service hands to a
job whose workflow names them, and a workflow of the attacker named
them all (`toJSON(secrets)`). A job prints what it holds, and in three
of the repositories the secrets left by the job log. The sandbox closes
the routes that end at a host of the attacker's, and it keeps a job
from what the runner and its network hold besides.

An `environment` table would not have kept these secrets either. A
workflow of the attacker names the secrets and gives each any name it
likes. The test files ran in the repositories' own test jobs, code that
a trusted workflow runs, which the table is for. But the credential
files they read under `_temp` are outside it, and a variable that the
tests need cannot be bound to them. `go test` builds the test binary
from the branch into a new file without a label, so listing the
variable fails every run of the tests, yours as well as the attacker's.
The table would have kept from the test files a listed secret that the
test job hands another step, which they can read neither from that step
nor from the worker's memory, and one that the job hands every step
with a job-wide `env:`, which fails the test step before the test
binary starts. The report names no such secret.

"Keep secrets from an attacker's jobs" says what would have kept these
secrets from such jobs.

`t3121-ci-sandbox` of shirudo's tests replays the posts, the test
binary, the key file, the agent and steps with and without the signing
token in a VM, with the upatch and without it, against stand-ins for
the runner, the CI service and the attacker. It runs no proxy, no CI
service and no `go test`, so what is said above of the tunnel and
webhook hosts, of the Vault, of the minted tokens and of the test
binary that `go test` builds follows from the rules and was not tested.

## Keep secrets from an attacker's jobs

An attacker reaches the secrets of a CI job in two ways: with a
workflow of their own, which takes no more than the right to push a
branch, and with their code under a workflow of yours, in a pull
request or a dependency. The HashiCorp jobs did both. The CI service
hands a job the secrets that its workflow names, on its own runners
too, where no upatch loads, and no rule of the sandbox tells an
attacker's workflow from yours. So most steps below are settings of
the CI service, which hold on every runner, and the others hold on a
runner of yours that loads this upatch. Each says what the sandbox
adds.

A step that is given a credential can print it to the job log, in any
encoding, and the log goes to the CI service. A test of a pull request
that needs a cloud credential gets it, whoever wrote the test. Only a
review of the code before the job runs keeps such a credential, and
the environments below are where a review fits in.

| Step | What it keeps from the attacker | Where |
|---|---|---|
| Keep release secrets in a deployment environment | the secrets of a release, from a workflow on a branch | GitHub, every runner |
| Tie cloud identities to a reviewed environment | cloud credentials, from code nobody reviewed | GitHub and the cloud |
| Limit where a cloud credential works | the use of a leaked credential away from the runner | the cloud, and a runner with this upatch |
| Limit a runner group to selected workflows | your runners, from workflows not listed | GitHub, documented for Enterprise Cloud |
| Gate jobs on your runner by workflow | your runner, from workflows not listed | a GitHub runner of yours, every plan |
| Block pushes of workflow files | the repository, from a branch with a new workflow | GitHub, private and internal repositories |
| Protect runners and variables on GitLab | protected variables and runners, from unprotected refs | GitLab |
| Keep the release key on the runner | the release key, from every job | a runner with this upatch |

### Keep release secrets in a deployment environment

GitHub hands a job every secret of its repository and its organization
that the workflow names, and `toJSON(secrets)` names them all. A secret
of an environment goes only to a job that names the environment, and
only once the environment's rules pass. Limit the environment to the
refs that release, and a workflow on any other branch gets none of its
secrets:

1. In the repository's settings, under Environments, create an
   environment, `release` for instance.
2. Under Deployment branches and tags, choose Selected branches and
   tags, and add a rule for the branch `main` and one for the tags
   `v*`. GitHub matches them against the ref of the run.
3. Under Required reviewers, add the people who approve a release, and
   select Prevent self-review, so that whoever started the run cannot
   approve it.
4. Add the secrets of the release under Environment secrets, and
   delete them from the secrets of the repository and the organization.
5. Name the environment in the job that releases:

   ```yaml
   jobs:
     release:
       environment: release
       runs-on: [self-hosted, release]
   ```

A run of `main` or of a `v*` tag still gets the secrets once a reviewer
approves it, so protect the branch and the tags with rulesets as well,
and read what you approve. GitHub Free, Pro and Team offer required
reviewers in public repositories alone, and deployment branches and
tags in private repositories from Pro and Team on.

The sandbox plays no part in this. On a runner of yours the environment
decides which secrets a job gets, and the sandbox where the job can
send them.

### Tie cloud identities to a reviewed environment

A job with `permissions: id-token: write` mints identity tokens, which
a cloud exchanges for the credentials of an identity that trusts them.
The cloud decides by the token's `sub` claim, which GitHub sets from
the job:

| The job | `sub` |
|---|---|
| names an environment | `repo:ORG/REPO:environment:NAME` |
| runs for a pull request | `repo:ORG/REPO:pull_request` |
| runs for a branch or a tag | `repo:ORG/REPO:ref:refs/heads/BRANCH`, `repo:ORG/REPO:ref:refs/tags/TAG` |

An identity that trusts `repo:ORG/REPO:pull_request` hands its
credentials to the tests of every pull request, those of an attacker
included. Have it trust an environment that a person approves:

1. Create an environment for the tests that need the cloud,
   `acceptance` for instance, with required reviewers, as the previous
   section says.
2. In the cloud, trust that environment's subject alone,
   `repo:ORG/REPO:environment:acceptance`: on Azure as the subject of
   the federated credential, on AWS in the trust policy of the role,
   with `token.actions.githubusercontent.com:sub` equal to it, and on
   Google Cloud in the attribute condition of the workload identity
   provider, on `assertion.sub`.
3. Name the environment, with `permissions: id-token: write`, in the job
   that runs those tests, and run the other tests in jobs without it.
4. Give the identity an account or a subscription of its own, used by
   these tests alone, with the rights they need and no more.

GitHub's OIDC reference also lists forms that hold the IDs of the owner
and the repository, so copy the exact subject from a token of your
repository. A reviewer who approves a run hands the credentials to the
code of that run, so read the change first. The sandbox plays no part
in the token's subject.

### Limit where a cloud credential works

A credential that a job holds can leave in the job log, as in the
HashiCorp jobs. A cloud that accepts it only from the runner's address
refuses it everywhere else:

1. Give the proxy of step 4 of "Set up a runner" a fixed public address
   for the connections it makes. A job in the sandbox reaches no host
   but the proxy, so every request with the credential comes from that
   address.
2. On AWS, deny the role every request from another address, in a
   policy of the role:

   ```json
   {
     "Effect": "Deny",
     "Action": "*",
     "Resource": "*",
     "Condition": {
       "NotIpAddress": { "aws:SourceIp": "203.0.113.7/32" },
       "Bool": { "aws:ViaAWSService": "false" }
     }
   }
   ```

   `aws:ViaAWSService` leaves out the requests that an AWS service makes
   for the role. A request through a VPC endpoint carries no
   `aws:SourceIp`, and there the condition takes `aws:VpcSourceIp`.
3. On Azure, a Conditional Access policy for workload identities blocks
   a service principal from outside the named locations you give it,
   the proxy's address among them. It needs Workload Identities Premium
   licenses, and covers the service principals registered in your
   tenant, not managed identities.

The code of the job still uses the credential from the runner, through
the proxy, for as long as the credential lasts and for whatever the
identity may do, so keep its rights small and its lifetime short.
Without the sandbox the address proves less. A job could open a tunnel
to a host of the attacker's, who would then send requests through it
from the runner's address.

### Limit a runner group to selected workflows

GitHub documents this for Enterprise Cloud. A runner group whose
workflow access is limited runs only the jobs that the listed workflows
define themselves:

1. In the organization's settings, under Actions, open Runner groups
   and select the group of the release runners, or create one.
2. Under Workflow access, choose Selected workflows, select the gear
   icon and enter the workflows, separated by commas, each with its
   owner, repository and branch:
   `my-org/my-repo/.github/workflows/release.yml@main`.
3. Save, and move the release runners into the group.

The sandbox holds for the jobs that the group's runners take, whichever
workflow they come from. The gate of the next section does the same as
the group on the runner itself.

### Gate jobs on your runner by workflow

A GitHub runner runs the script that `ACTIONS_RUNNER_HOOK_JOB_STARTED`
names before the first step of every job, and runs no step of a job
when the script fails. `github-job-gate.sh` of this package fails every
job whose workflow is not in a list you keep, so a workflow that an
attacker pushes to a branch, or brings in a pull request, runs no step
on this runner. It does on every plan what a runner group limited to
selected workflows does.

1. Install the script, owned by root, outside the runner's directory,
   where GitHub asks such a script to be:

   ```sh
   install -d -m 0755 /opt/ci-sandbox
   install -m 0755 github-job-gate.sh /opt/ci-sandbox/
   ```

2. List the workflows that may run on this runner in
   `/etc/ci-sandbox/workflows`, owned by root, one per line: the path of
   the workflow with its owner and repository, `@` and the ref, as
   GitHub sets `GITHUB_WORKFLOW_REF`, then the events that may start it.
   A `*` matches any text, `/` included, and a line without events
   allows every event:

   ```
   # owner/repository/.github/workflows/file@ref  events
   my-org/my-repo/.github/workflows/release.yml@refs/heads/main  push workflow_dispatch
   my-org/my-repo/.github/workflows/release.yml@refs/tags/v*  push
   ```

3. Name the script in the `.env` file of the runner's directory, which
   belongs to root like the rest of it, and restart the runner's
   service:

   ```sh
   echo ACTIONS_RUNNER_HOOK_JOB_STARTED=/opt/ci-sandbox/github-job-gate.sh >>/opt/actions-runner/.env
   ```

4. Start a workflow that is not in the list. Its job fails in "Set up
   runner" with a line such as:

   ```
   github-job-gate: my-org/my-repo/.github/workflows/ci.yml@refs/heads/x on push is not in /etc/ci-sandbox/workflows
   ```

List only workflows that run code someone reviewed, on the events that
start them for such code. `pull_request_target` and `workflow_run`
start a workflow from your own branch for a pull request or another
run, whose code the workflow may then run, so leave those events out of
its line unless it runs none of that code. GitHub ignores a `GITHUB_*`
variable that a workflow sets, so a job cannot take the name of another
workflow.

The worker runs the gate, so the gate runs in the job's sandbox, as the
job's user, before any of the job's code. The job's user cannot change
the script, the list or `.env`, which root owns. The gate keeps an
attacker's workflow off this runner, not the secrets out of the
attacker's job: such a workflow that asks for a runner of GitHub's gets
its secrets there, so the gate goes with the environments above. When
the gate runs, the worker holds the job's secrets already, but no step
of the job runs to read them. The gate has not run under a GitHub
runner. `t3016-ci-sandbox-job-gate` runs it with the variables that a
runner sets for a job.

### Block pushes of workflow files

A push ruleset refuses a push whose commits change the paths it names.
GitHub offers push rulesets for private and internal repositories, from
the Team plan on, and none for a public repository such as HashiCorp's.

1. In the repository's settings, under Rules, create a push ruleset.
2. Under Restrict file paths, add `.github/workflows/**`, and the paths
   of the local actions that workflows run, `.github/actions/**` for
   instance.
3. Put the people who maintain the workflows in the bypass list, and
   set the enforcement to Active.

The ruleset holds for the repository's forks too. It keeps a new
workflow off a branch, not the code that a workflow already runs, the
tests of a pull request among it. The sandbox plays no part in this.

### Protect runners and variables on GitLab

GitLab has both halves: a protected variable goes only to pipelines on
protected branches and tags, and a protected runner runs only their
jobs.

1. Protect the refs that release. Under Settings > Repository > Branch
   rules, add a rule for `main` and limit Allowed to push and merge to
   maintainers. Under Protected tags, add `v*` with Create wildcard, and
   limit Allowed to create to maintainers.
2. Under Settings > CI/CD > Variables, edit each secret and select
   Protect variable.
3. Under Settings > CI/CD > Runners, edit the runner of "Set up a GitLab
   runner" and select Protected.

A merge request pipeline gets neither, unless Allow merge request
pipelines to access protected variables and runners is set, and then
only when both branches are protected and in the project and whoever
started it may merge into the target. Leave it off. The `gitlab-job`
sandbox holds for the jobs that the protected runner takes.

### Keep the release key on the runner

A release key that is no secret of the CI service is one that no
workflow can name, the attacker's included. Step 5 of "Set up a runner"
keeps it on the runner:

1. Put the key in a file of a `secrets` policy, under `/etc/ci-secrets/`
   with the shipped Beefile, readable by the agent's user alone.
2. Run an agent from the service manager, as a user other than the
   job's, that signs with the key and listens on a Unix socket, and list
   the socket under `unix` of the sandbox.
3. Load the upatch again, so that the key file carries its label.

A job cannot open the file, under its name or through a link to it,
and cannot read the agent's memory or environment. For as long as it
runs it can ask the agent for signatures, so the agent has to check
what it signs for. The package ships no agent.

Three more steps need code that the package does not have yet, and
"Open work" describes them: an agent that checks the identity token of
a job before it signs, a rule that holds the files a task writes while
it holds a variable, and a broker that keeps a cloud credential and
adds it to the requests of a job.

## Kernels and cost

The programs read the policy bits of a task or a socket and the rules,
which never change after the load. The one value that runs share is
the number of the last job, which an exec that enters a sandbox raises
with an atomic add. The job of a task and the variables it holds are
written as it executes and as its parent forks it, and the job of a
Unix socket as it is created: 64-bit values, which another task reads
whole. So the programs are right on every preemption model. The open
hook reads the label into a buffer of the task's own.

A task in no sandbox pays one task-storage lookup at each hook: the LSM
hooks of `execve()`, `fork()`, `socket()`, `connect()`, `sendmsg()`
with an address, a Unix socket's creation, `connect()` and datagram
send, `open()`, an access to another task's memory and `kill()`. Every
packet the machine sends from a socket pays one socket-storage lookup.
A task in a sandbox pays a scan of the rules on top, at most 128
network rules or 32 socket addresses of 112 bytes, one read of the
file's xattr at each `open()`, and a socket-storage entry for each Unix
socket it creates. A task in a sandbox that lists a variable pays at
each `execve()` a read of each argument and variable, and one more for
each further 255 bytes of a long one, a comparison of each variable's
name with the names listed, which most names fail in their first eight
bytes, and a read of the file's xattr when a listed variable comes with
it.

The environment check reads the strings of an exec from `bprm->mm`
before `execve()` commits, with `bpf_copy_from_user_mm_str()`. bpf-next
has that kfunc, and lets a BPF program pass it `bprm->mm`, since
2026-09-18. On an earlier kernel the upatch does not load.

## Open work

These pieces are missing. The demo and the Docker executor concern
GitLab's runners alone.

### A demo on a GitLab instance

"Set up a GitLab runner" has not run against a GitLab instance, since
`t3121` hands `gitlab-run-exec.sh` stage scripts of its own. A demo
needs a GitLab project, a runner registered with the custom executor on
a shirudo target that loads this upatch, a forward proxy on
`127.0.0.1:3128` that allows only the instance and the storage of the
cache, and a signing agent whose socket the `unix` rule lists.

Its pipeline has a job that signs through the agent, and jobs that try
what the steps of `testing/functional/upatch/t3121-ci-sandbox.py` try:
post a variable to a host outside, read `config.toml` and a file of
`ci-secrets`, read the agent's `/proc/<pid>/environ`, signal the agent,
and leave a process running for the next job. Those steps expect the
test's own services and paths, so the demo needs its own. Without the
upatch every attempt succeeds. With it each should fail in the job log,
while the signing job still passes.

The demo has to check what the tests do not:

- GitLab's documentation of the custom executor requires the
  `gitlab-runner` binary in the `PATH` of the stages, for the cache and
  the artifacts. `gitlab-run-exec.sh` starts each stage with the
  environment that `setpriv --reset-env` sets, in which util-linux 2.39
  sets `PATH` to `/usr/local/bin:/usr/bin` and `HOME` to the user's home
  directory. Check that each stage finds the binary and reaches the
  instance through the proxy.
- The cleanup leaves the files of the job's user, as "Limits" says.
  Check whether a file that one job writes runs in a later one, as a
  hook that a `~/.gitconfig` names would run in the next `get_sources`
  stage, and have `gitlab-cleanup-exec.sh` remove what it must.

### A signing agent that checks ID tokens

The package ships no agent, and an agent that signs for every job signs
for an attacker's job too. A GitLab job can prove which job it is. A
job that names an audience under `id_tokens` gets a JWT from the
instance, signed with RS256, in the variable of that name, and sends it
with each request. `sign-release` stands for the agent's client:

```yaml
release:
  id_tokens:
    SIGNING_TOKEN:
      aud: ci-sandbox-signer
  script:
    - sign-release "$SIGNING_TOKEN" dist/release.tar.gz
```

Before it signs, the agent checks:

- the signature, with the keys at the `jwks_uri` of
  `<instance>/.well-known/openid-configuration`, which is
  `https://gitlab.com/oauth/discovery/keys` for gitlab.com;
- `iss`, the instance, `aud`, the agent's own value, `exp` and `nbf`,
  and that it has not seen the `jti` before;
- `project_path`, `ref_type`, `ref_protected` and, for a job with an
  environment, `environment_protected`, against the projects and refs
  that may sign, protected tags of one project for instance;
- `ci_config_ref_uri`, so that the pipeline definition comes from that
  ref of that project and not from another;
- `runner_id`, this runner's, and `runner_environment`, `self-hosted`,
  so that a token that a job on another runner got does not sign here.

The token cannot tell whether the code at a protected ref is what its
maintainers meant. Whoever may push there, and whatever the job pulls
in, still gets signatures. Run the agent from the service manager as a
user other than the job's, label its key as one of `ci-secrets` and
list its socket under `unix`. It fetches the keys from the instance
itself, outside the sandbox.

A GitHub job gets such a token when its workflow grants
`id-token: write`. It asks for one at `ACTIONS_ID_TOKEN_REQUEST_URL`,
with `&audience=ci-sandbox-signer` appended and
`ACTIONS_ID_TOKEN_REQUEST_TOKEN` as its bearer token. The agent takes
the keys from the `jwks_uri` of
`https://token.actions.githubusercontent.com/.well-known/openid-configuration`
and checks `iss`, `aud`, `exp` and `nbf` as above. GitHub's claims for
the rest are `repository`, `ref`, `environment`, `workflow_ref`, which
holds the workflow's path and ref, and `runner_environment`, which is
`self-hosted` on a runner of yours.

### Command lines of other jobs

Every task reads the `/proc/<pid>/cmdline` of every other, as
`proc_pid_cmdline_read()` checks no access. The `ptrace_access_check`
hook, which keeps a job out of `environ`, `mem` and `fd`, does not run
for it. A job that passes a secret as an argument, as
`curl -H "PRIVATE-TOKEN: $TOKEN"` does, shows the secret to every other
job and to a process an earlier job left. Mounting `/proc` with
`hidepid=invisible` hides the tasks of other users only, and the jobs
share one.

The upatch can refuse the open. In `sandbox_open`, the
`lsm.s/file_open` program, a task in a sandbox that opens a file named
`cmdline` on procfs, whose superblock has the magic `PROC_SUPER_MAGIC`
(`0x9fa0`), gets `EACCES` when the file's task is outside its job. The
inode is the `vfs_inode` of a `struct proc_inode`, which `vmlinux.h`
has. Its `pid` gives the number in the initial namespace at
`numbers[0].nr`, which `bpf_task_from_pid()` turns into a task for
`outside_job()`, and `bpf_task_release()` drops the task after. Cover
`/proc/<pid>/task/<tid>/cmdline` too, and decide about `comm` and
`stat`, which hold the command name without its arguments. `t3121`
needs a step that reads the command line of the next job's process,
beside `next-environ`.

### The Docker executor

The Docker and Kubernetes executors run each stage in a container that
the container engine starts, from the files of an image. Those carry no
label, so no stage enters the sandbox. Docker-in-Docker needs
`privileged = true`, which makes a job root, and root is not held.

An approach to try keeps the custom executor and drives the engine from
its scripts. `prepare_exec` starts a container for the job with a
statically linked shell of the host bind-mounted read-only, `run_exec`
runs each stage with `docker exec -i <container> <shell>` and the script
on standard input, and `cleanup_exec` removes the container. A bind
mount shows the host's inode with its label, so the exec of the shell
puts the stage in the sandbox, whatever the image. To check:

- Docker runs a container's processes as root unless told otherwise.
  Run each stage with `--user` set to an unprivileged id, and the
  container with `--cap-drop ALL` and
  `--security-opt no-new-privileges`.
- A container has a network namespace of its own, where `127.0.0.1` is
  not the host's. The proxy has to listen on an address of the bridge,
  and the rules name that address. The egress check is attached to the
  root cgroup, so it also sees what containers send.
- The cache and artifact stages need `gitlab-runner` in the container,
  as the demo entry says.
- No container gets the engine's socket.

Labeling the engine's runtime instead would put every container of the
machine in the sandbox, since a task keeps the bits of what it executed
across a later `execve()`. That fits only a machine that runs nothing
but jobs.

### Files that a holder writes

An `environment` table keeps a variable from the tasks that do not hold
it, but not the files that a holder writes. A bound program that saves
the credential it got, as `docker login` writes
`~/.docker/config.json`, leaves it to every later step of the job. A
rule could hold such a file as its writer holds the variable. The
upatch would label each file that a holder creates or opens for
writing with the variables it holds, and refuse its open to a task
that does not hold them all, as `ptrace_access_check` refuses the
holder's memory. The label has to last, so it is an extended attribute
in the `security.bpf.shirudo` namespace and not a mark of the inode,
which the kernel drops with the inode. `rename()` and `link()` need the
same check as the open. The rule would not have kept the credential
files of the HashiCorp jobs, which the tests were meant to read.

### A broker for cloud credentials

A test that needs a cloud credential gets it, and can print it. A
broker could hold the credential instead, as the signing agent holds
the key: a program that the service manager starts, outside the job,
reads the credential from a file of a `secrets` policy and adds it to
each request for the cloud's API that a job sends it. The job uses the
credential while it runs, for whatever the identity may do, and never
holds it. On AWS the broker signs each request with Signature Version
4. Azure and Google Cloud take a bearer token, which the broker can add
only to a request it decrypts, so the job has to trust a certificate
authority of the broker's for the hosts of those APIs.
