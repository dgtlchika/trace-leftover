# Changelog

All notable changes to trace-leftover are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Entries under [Unreleased] move into a dated release section when a
version tag is cut.

## [Unreleased]

### Added

- New scan target: rabbitmqadmin configuration (`rabbitmqadmin`). Per the RabbitMQ management CLI documentation (verified 2026-12-15), rabbitmqadmin reads node connection settings from a configuration file whose default path is `$HOME/.rabbitmqadmin.conf`, and each node section can carry a plaintext `password` (the original INI-style example shows `password = guest`; the v2 TOML format keeps the same per-node password field). The password is caught by the existing `generic_assignment` pattern. Only the documented default location is scanned; a `--config` override location is out of scope.
- New scan target: Couchbase cbq shell history (`cbq-history`). Per the Couchbase cbq shell documentation (verified 2026-12-15), the cbq shell stores the history for every session (all commands executed in a session are stored in history), and by default history is stored in `~/.cbq_history`. Commands are stored as entered, so a `CREATE USER ... WITH PASSWORD '...'` statement typed in a session leaves the account password in plaintext there (caught by the existing `fetchmail_password` pattern). Only the documented default location is scanned; a `HISTFILE` override is out of scope.
- New scan target: KornShell history (`ksh-history`). Per the Korn Shell documentation (the `HISTFILE` variable in the Korn Shell manual, and IBM's AIX Korn Shell command history documentation, verified 2026-12-15), ksh saves the commands entered at the terminal to a history file; the file named by `HISTFILE` is used when it is set, and when `HISTFILE` is not set (or not writable) the default is `$HOME/.sh_history`. Commands are stored as entered, so an assignment typed at the prompt such as `DB_PASSWORD=...`, or a command line carrying a `password=...` argument, leaves that password in plaintext in that file. No existing target reached `~/.sh_history`. The password is caught by the existing `generic_assignment` pattern; a pre-implementation probe confirmed that pattern fires on such assignment / password lines at this path, while ordinary commands do not fire. Fixtures plant a dummy password assignment in a fixture `.sh_history`; the new (`.sh_history`, `generic_assignment`) expected pair and the dedicated `--only ksh-history` test carry the mutation check. No local `.sh_history` existed on kohaku-01, so the fixture layout is documentation-based (a custom `HISTFILE` location is out of scope).
- New scan target: WildFly / JBoss CLI history (`jboss-cli-history`). Per the WildFly documentation (Command Line Interface, docs.jboss.org, verified 2026-12-15), command (and operation request) history is enabled by default, is kept both in memory and in a file on disk so it is preserved between CLI sessions, and the history file is named `.jboss-cli-history` and is automatically created in the user's home directory. Commands are stored verbatim, so a high-level command such as `data-source add` with a `--password` argument, or an operation request carrying a `password` attribute, leaves that password in plaintext in that file. No existing target reached `~/.jboss-cli-history`. The password is caught by the existing `generic_assignment` pattern; a pre-implementation probe confirmed that pattern fires on such data-source / operation lines at this path, while ordinary commands do not fire. Fixtures plant a dummy datasource password in a fixture `.jboss-cli-history`; the new (`.jboss-cli-history`, `generic_assignment`) expected pair and the dedicated `--only jboss-cli-history` test carry the mutation check. No local `.jboss-cli-history` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Impala shell history (`impala-history`). Per the Apache Impala Shell Command Reference (impala.apache.org, verified 2026-12-15), the shell's `history` command maintains an enumerated cross-session command history, and that history is stored in the `~/.impalahistory` file in the user's home directory. Statements are stored verbatim, so a CREATE EXTERNAL TABLE statement typed in a session whose JDBC TBLPROPERTIES carry a `jdbc.password` leaves that password in plaintext in that file. The existing `impala-shell` target reaches only the `~/.impalarc` config file, not this history file. The jdbc.password property is caught by the existing `generic_assignment` pattern; a pre-implementation probe confirmed that pattern fires on such a CREATE EXTERNAL TABLE line at this path (and that `database_connection_url` fires on a jdbc URL with embedded userinfo at this path), while ordinary statements do not fire. Fixtures plant a dummy JDBC password in a fixture `.impalahistory`; the new (`.impalahistory`, `generic_assignment`) expected pair and the dedicated `--only impala-history` test carry the mutation check. No local `.impalahistory` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Flink SQL Client history (`flink-sql-history`). Per the Apache Flink SQL Client documentation (verified 2026-12-15), the SQL Client's `-hist`/`--history` option names the file the command history is saved into, and when it is not specified one is auto-generated under the user's home directory; the SQL Client source names that default file `.flink-sql-history` in the home directory. Statements are stored verbatim, so a CREATE TABLE statement typed in a session whose WITH clause carries a connector password (`'password' = '...'` in the jdbc connector properties) leaves that password in plaintext in that file. No existing target reached it. The password property is caught by the existing `generic_assignment` pattern; a pre-implementation probe confirmed that pattern fires on such a CREATE TABLE line at this path (and that `database_connection_url` fires on a jdbc URL with embedded userinfo at this path). Fixtures plant a dummy connector password in a fixture `.flink-sql-history`; the new (`.flink-sql-history`, `generic_assignment`) expected pair and the dedicated `--only flink-sql-history` test carry the mutation check. No local `.flink-sql-history` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: legacy mongo shell history (`dbshell-history`). Per MongoDB's mongo shell documentation (the mongo Shell Quick Reference in the MongoDB manual, verified 2026-12-15), command history for the legacy `mongo` shell is stored in the `~/.dbshell` file. Commands are stored verbatim, so a connection made inside the shell with an embedded credential (`Mongo("mongodb://user:password@host")` / `connect("mongodb+srv://user:password@host")`) leaves the password in plaintext in that file. No existing target reached it (the mongosh target reads the distinct `~/.mongodb/mongosh/mongosh_repl_history` file of the newer shell). The embedded password is caught by the existing `database_connection_url` pattern; a pre-implementation probe confirmed that pattern fires on both the Mongo() and connect() lines at this path (the `db.auth("user", "password")` argument form is not matched by any existing pattern and is out of scope). Fixtures plant a dummy connection string in a fixture `.dbshell`; the new (`.dbshell`, `database_connection_url`) expected pair and the dedicated `--only dbshell-history` test carry the mutation check. No local `.dbshell` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: arangosh history (`arangosh-history`). Per the official ArangoDB user-management documentation (docs.arango.ai, verified 2026-12-15), creating or changing a user in arangosh uses calls such as `users.save('JohnSmith', 'mypassword')` on the `@arangodb/users` module, and the documentation explicitly warns that running the command like this may store the password literally in ArangoShell's history; the ArangoDB repository's client-tools Dockerfile notes arangosh persists `.arangosh.history` in the home directory. No existing target reached `~/.arangosh.history`. The scan uses a new dedicated `arangosh_users_password` pattern anchored on the users save / update / replace / isValid calls, with its scan_bytes path guard restricted to `.arangosh.history`; a pre-implementation probe confirmed no existing pattern fired on such a line at that path before the change. Fixtures plant a dummy password in the fixture history file; the new (`.arangosh.history`, `arangosh_users_password`) expected pair and the dedicated `--only arangosh-history` test carry the mutation check. No local arangosh history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: code-server (`code-server`). Per code-server's official FAQ (coder.com/docs/code-server, verified 2026-12-15), the first start writes a configuration file at `~/.config/code-server/config.yaml` holding bind-addr, auth, password and cert, and the `password` line holds the login password in plaintext (a random password is generated for each new config.yaml); the login it gates gives a full shell as the user. No existing target reached that file. The password is caught by the existing `generic_assignment` pattern; a pre-implementation probe confirmed that pattern fires exactly once on the password line at this path, does not fire on the argon2 `hashed-password:` line, and does not fire on the bind-addr / auth / cert lines. Fixtures plant a dummy password in a fixture `config.yaml` under `.config/code-server/`; the (`config.yaml`, `generic_assignment`) expected pair already exists in the fixture set, so the dedicated `--only code-server` test carries the mutation check. No local code-server config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: gnuplot history (`gnuplot-history`). Per the gnuplot manual's XDG notes and the 5.4.6 release notes (gnuplot.info, verified 2026-12-15), session command history is saved to `$XDG_STATE_HOME/gnuplot_history` (XDG_STATE_HOME defaults to `~/.local/state`, so `~/.local/state/gnuplot_history`); if that file is not found, `$HOME/.gnuplot_history` is used, as in previous gnuplot versions. The files save entered commands verbatim, so an assignment typed in a session such as `password = "..."` leaves that secret in plaintext in those files. No existing target reached either path. The scan reuses the existing `generic_assignment` pattern; a pre-implementation probe confirmed that pattern fires on such a line at those paths and that ordinary commands do not fire. Fixtures plant a dummy password in both fixture history files and add the expected pairs (`gnuplot_history`, `generic_assignment`) and (`.gnuplot_history`, `generic_assignment`); the dedicated `--only gnuplot-history` test carries the mutation check. No local gnuplot history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Xmaxima history (`xmaxima-history`). Per the Maxima manual's Runtime Environment chapter (maxima.sourceforge.io, verified 2026-12-15), the history of the last 200 commands entered in Xmaxima is saved in a file named `xmaxima_history` inside a `maxima` sub-directory of the user's local configuration directory (on Linux usually `~/.config`, so `~/.config/maxima/xmaxima_history`); when the local configuration directory is not found, the file is saved in the user's home directory under the name `.xmaxima_history`, which is also the location the maxima(1) man page documents. The files save entered commands verbatim, so an assignment typed in a session such as `password: "...";` leaves that secret in plaintext in those files. No existing target reached either path. The scan reuses the existing `generic_assignment` pattern; a pre-implementation probe confirmed that pattern fires on such a line at those paths and that ordinary statements do not fire. Fixtures plant a dummy password in both fixture history files and add the expected pairs (`xmaxima_history`, `generic_assignment`) and (`.xmaxima_history`, `generic_assignment`); the dedicated `--only xmaxima-history` test carries the mutation check. No local Xmaxima history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: tclsh history (`tclsh-history`). Per the tclreadline man page (tclreadline(3tcl), Debian manpages, verified 2026-12-15), the `.tclsh-history` file in the HOME directory is the default history file for tclsh sessions using tclreadline: on startup commands are read from this file, and on exit the readline history is written to it. The file saves entered lines verbatim, so a statement typed in a session such as `set db-password "..."` leaves that secret in plaintext in that file. No existing target reached it. The scan reuses the existing `fetchmail_password` pattern; a pre-implementation probe confirmed that pattern fires on such a line at that path and that ordinary statements do not fire. Fixtures plant a dummy password in the fixture history file and add the expected pair (`.tclsh-history`, `fetchmail_password`); the dedicated `--only tclsh-history` test carries the mutation check. No local tclsh history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Sybase isql history (`sybase-isql-history`). Per the SAP/Sybase ASE isql documentation (Activating command history, infocenter.sybase.com, verified 2026-12-15), when command history persistence is enabled with `--history p`, isql retrieves and stores the command history log in a default file: on UNIX that is `$HOME/.sybase/isql/isqlCmdHistory.log`. The file saves interactively issued commands verbatim, so a statement typed in a session such as `create login app with password = '...'` leaves the login password in plaintext in that file. No existing target reached it. The scan reuses the existing `generic_assignment` pattern; a pre-implementation probe confirmed that pattern fires on such a line at that path and that ordinary statements do not fire. Fixtures plant a dummy password in the fixture history file and add the expected pair (`isqlCmdHistory.log`, `generic_assignment`); the dedicated `--only sybase-isql-history` test carries the mutation check. No local Sybase isql history existed on kohaku-01, so the fixture layout is documentation-based. Extended 2026-12-16: the target now also scans the Windows default from the same documentation, `%APPDATA%\Sybase\isql\isqlCmdHistory.log` (as `AppData/Roaming/Sybase/isql/isqlCmdHistory.log` under the scanned home); a pre-implementation probe confirmed a Windows-only fixture home yielded no findings before the change and the expected `generic_assignment` finding after it, and the dedicated test now covers both files with a path-exact mutation check on the Windows file.
- New scan target: HenPlus history (`henplus-history`). Per the HenPlus source (neurolabs/henplus HenPlus.java, verified 2026-12-15), `HISTORY_NAME` is `history` and `HENPLUSDIR` is `.henplus`, with the config directory defaulting to the user home, so the default history path is `~/.henplus/history`; the HenPlus documentation says it stores the commandline history in that directory. The file saves the entered commands verbatim, so a statement typed in a session such as `ALTER LOGIN app WITH PASSWORD = '...'` leaves the account password in plaintext in that file. No existing target reached it. The scan reuses the existing `generic_assignment` pattern; a pre-implementation probe confirmed that pattern fires on such a line at that path and that ordinary statements do not fire. Fixtures plant a dummy password in the fixture history file; the expected pair (`history`, `generic_assignment`) already exists in the fixture expectations via other history targets, so the dedicated `--only henplus-history` test carries the mutation check. No local HenPlus history existed on kohaku-01, so the fixture layout is source-based.
- New scan target: Valkey CLI history (`valkey-history`). Per the official Valkey CLI documentation (valkey-doc topics/cli.md, verified 2026-12-15), the command execution history is preserved between restarts of valkey-cli in a file named `.valkeycli_history` inside the user home directory (the `VALKEYCLI_HISTFILE` environment variable, named in src/valkey-cli.c, can override it). The file saves the entered commands verbatim, so an `AUTH [username] password` command typed in a session leaves the server password in plaintext in that file. No existing target reached it (the redis-cli target reads `~/.rediscli_history` only). The scan reuses the `rediscli_auth_password` pattern with its scan_bytes path guard extended to `.valkeycli_history`; a pre-implementation probe confirmed no pattern fired on such a line at that path before the change, and that the pattern fires on the same line under `.rediscli_history`. Fixtures plant a dummy password in the fixture history file; the new (`.valkeycli_history`, `rediscli_auth_password`) expected pair and the dedicated `--only valkey-history` test carry the mutation check. No local valkey-cli history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: IRedis history (`iredis-history`). Per the IRedis default configuration file (iredis/data/iredisrc in the laixintao/iredis repository, verified 2026-12-15), the `history_location` setting defaults to `~/.iredis_history`. The file saves the commands entered in the interactive client verbatim, so an `AUTH [username] password` command typed in a session leaves the server password in plaintext in that file. No existing target reached it (the redis-cli target reads `~/.rediscli_history` only). The scan reuses the `rediscli_auth_password` pattern with its scan_bytes path guard extended to `.iredis_history`; a pre-implementation probe confirmed no pattern fired on such a line at that path before the change. Fixtures plant a dummy password in the fixture history file; the new (`.iredis_history`, `rediscli_auth_password`) expected pair and the dedicated `--only iredis-history` test carry the mutation check. No local iredis history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: mycli history (`mycli-history`). Per the mycli configuration documentation (mycli.net/config, verified 2026-12-15), the sample configuration shows `history_file = ~/.mycli-history` as the interactive query history location. The file saves the queries entered in the REPL verbatim, so a statement typed in a session such as `CREATE USER fixture IDENTIFIED BY '...'` (the MySQL user-management shape, with the password as a plaintext string literal; ALTER USER uses the same IDENTIFIED BY shape) leaves that password in plaintext in the history file. The existing mycli target only reached the configuration files `~/.myclirc` and `~/.config/mycli/myclirc`, not this history file. The scan reuses the `mysql_identified_by` pattern (whose regex already covers the `IDENTIFIED BY '...'` shape) with its scan_bytes path guard extended to `.mycli-history`; a pre-implementation probe confirmed no pattern fired on IDENTIFIED BY lines at that path before the change. Fixtures plant a dummy password in the fixture history file; the new (`.mycli-history`, `mysql_identified_by`) expected pair and the dedicated `--only mycli-history` test carry the mutation check. No local mycli history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: usql history (`usql-history`). Per the usql env package documentation (pkg.go.dev/github.com/xo/usql/env, verified 2026-12-15), the history file defaults to `~/.usql_history` (overridden by the `USQL_HISTORY` environment variable). The file saves the commands entered in the interactive interpreter verbatim, so a connect command typed in a session such as `\c postgres://user:password@host/db` (the database password in the URL userinfo) and an `ALTER USER ... WITH PASSWORD '...'` statement both leave that password in plaintext in the history file. The existing usql target only reached the configuration file `~/.config/usql/config.yaml`, not this history file. A pre-implementation probe confirmed the existing `database_connection_url` pattern fires on the connect line at that path and `fetchmail_password` fires on the ALTER USER line, so no dedicated pattern was added. Fixtures plant a dummy password in the fixture history file; the new (`.usql_history`, `database_connection_url`) and (`.usql_history`, `fetchmail_password`) expected pairs and the dedicated `--only usql-history` test carry the mutation check. No local usql history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: mssql-cli history (`mssqlcli-history`). Per the mssql-cli source (dbcli/mssql-cli: `mssqlcli/config.py` and `mssqlcli/mssql_cli.py`, verified 2026-12-15), the `history_file` setting names where mssql-cli keeps its interactive query history, and its default resolves to `config_location() + "history"`, where `config_location()` on Unix is `~/.config/mssqlcli/`, so the default history path is `~/.config/mssqlcli/history` (the mssqlclirc sample comment names a `~/.config/mssql-cli/` spelling, but the code path is authoritative). The file saves the queries entered in the REPL verbatim, so a T-SQL statement typed in a session such as `ALTER LOGIN app WITH PASSWORD = '...'` leaves that password in plaintext in the history file. No existing target reached that file. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on such a line at that path (1 hit), so no dedicated pattern was added. Fixtures plant a dummy password in the fixture history file; the (`history`, `generic_assignment`) expected pair already exists in the fixture set, so the dedicated `--only mssqlcli-history` test carries the mutation check. No local mssql-cli history existed on kohaku-01, so the fixture layout is source-based.
- New scan target: MonetDB mclient history (`mclient-history`). Per the MonetDB mclient source (clients/mapiclient/ReadlineTools.c, verified 2026-12-15), when history saving is enabled (mclient `-H` / `--history`) the client saves its command history to a file in the user's home directory named `.mapiclient_history_<language>`, e.g. `.mapiclient_history_sql` for the default SQL language. The file saves the statements verbatim, so a statement typed in a session such as `CREATE USER ... WITH PASSWORD '...'` (the documented MonetDB user-creation syntax) leaves that password in plaintext in the history file. No existing target reached those files. A pre-implementation probe confirmed the existing `fetchmail_password` pattern fires on such a line at that path (1 hit), so no dedicated pattern was added. Fixtures plant a dummy password in a fixture history file; the new (`.mapiclient_history_sql`, `fetchmail_password`) expected pair and the dedicated `--only mclient-history` test carry the mutation check. No local mclient history existed on kohaku-01, so the fixture layout is source-based.
- New scan target: Apache IoTDB CLI history (`iotdb-history`). Per the Apache IoTDB CLI source (iotdb-client/cli JlineUtils.java, verified 2026-12-15), unless CLI history is disabled the CLI saves its command history to a file in the user's home directory named `.iotdb_history-<host hash>-<port>-<username hash>`, one file per server/user combination. The file saves the commands verbatim, so a statement typed in a session such as `CREATE PIPE ... WITH SINK (..., 'password' = '...')` (the documented IoTDB Pipe sink password parameter) leaves that password in plaintext in the history file. No existing target reached those files. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on such a line at that path (1 hit), so no dedicated pattern was added. Fixtures plant a dummy password in a fixture history file; the new (`.iotdb_history-123456789-6667-987654321`, `generic_assignment`) expected pair and the dedicated `--only iotdb-history` test carry the mutation check. No local IoTDB CLI history existed on kohaku-01, so the fixture layout is source-based.
- New scan target: Apache Hive CLI history (`hive-history`). Per the Apache Hive CLI documentation (LanguageManual Cli, verified 2026-12-15), the Hive CLI logs the commands entered in an interactive session (the most recent 100,000 lines) to `$HOME/.hivehistory`. The file saves the commands verbatim, so a statement typed in a session such as `set hive.jdbc.password=...` leaves that JDBC password in plaintext in the history file. No existing target reached that file (the separate `beeline-history` target covers `~/.beeline/history` only). A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on such a line at that path (1 hit), so no dedicated pattern was added. Fixtures plant a dummy password in the fixture history file; the new (`.hivehistory`, `generic_assignment`) expected pair and the dedicated `--only hive-history` test carry the mutation check. No local Hive CLI history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: pgcli history (`pgcli-history`). Per the pgcli configuration documentation (pgcli.com/config, verified 2026-12-15), the `history_file` setting names where pgcli keeps its interactive query history, and its documented default location on Unix/Linux is `~/.config/pgcli/history`. The file saves the queries entered in the REPL verbatim, so a statement typed in a session such as `ALTER USER app WITH PASSWORD '...'` leaves that password in plaintext in the history file. The existing pgcli target only reached the config file at `~/.config/pgcli/config`, not this history file. A pre-implementation probe confirmed the existing `fetchmail_password` pattern fires on such a line at that path (1 hit), so no dedicated pattern was added. Fixtures plant a dummy password in the fixture history file; the new (`history`, `fetchmail_password`) expected pair and the dedicated `--only pgcli-history` test carry the mutation check. No local pgcli history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Guile history (`guile-history`). Per the Guile Reference Manual (gnu.org, Loading Readline Support, verified 2026-12-15), once the `(ice-9 readline)` module is activated, all lines entered interactively are stored in a history, and when the Guile session is quit the history is saved to the file `.guile_history` in the user's home directory (a different file can be chosen with the `GUILE_HISTORY` environment variable) and read in when Guile starts again. The file saves entered lines verbatim, so a definition typed in a session such as `(define db-password \"...\")` leaves that secret in plaintext in the history file. No existing target reached that path. A pre-implementation probe confirmed the existing `fetchmail_password` pattern fires on such a line at that path (1 hit), so no dedicated pattern was added. Fixtures plant a dummy password in the fixture history file; the new (`.guile_history`, `fetchmail_password`) expected pair and the dedicated `--only guile-history` test carry the mutation check. No local Guile history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: utop history (`utop-history`). Per the utop documentation (ocaml.org package docs for utop, verified 2026-12-15), utop is the improved OCaml toplevel whose `UTop.history_file_name` setting names the file its line history is loaded from and saved to; the documented locations are the legacy `~/.utop-history` and, in current releases that follow the XDG base directory specification, `utop-history` under `$XDG_STATE_HOME/utop` (default `~/.local/state/utop/utop-history`). Both files save typed phrases verbatim, so a binding typed in a session such as `let db_password = \"...\";;` leaves that secret in plaintext in the history file. No existing target reached either path. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on such a line at both paths (1 hit each), so no dedicated pattern was added. Fixtures plant a dummy password in both fixture history files; the new (`.utop-history`, `generic_assignment`) and (`utop-history`, `generic_assignment`) expected pairs and the dedicated `--only utop-history` test carry the mutation check. No local utop history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Clojure REPL history (`clj-history`). Per the official Clojure CLI reference (clojure.org, verified 2026-12-15), `clj` is the Clojure CLI wrapper that uses rlwrap for REPL line editing, and rlwrap stores the wrapped command's history in `~/.<command>_history` -- for `clj` that is `~/.clj_history`. The file saves typed lines verbatim, so a definition typed in a session such as `(def db-password \"...\")` leaves that secret in plaintext in the history file. No existing target reached that path. A pre-implementation probe confirmed the existing `fetchmail_password` pattern fires on such a line at that path (1 hit), so no dedicated pattern was added. Fixtures plant a dummy password in a fixture `.clj_history` file; the new (`.clj_history`, `fetchmail_password`) expected pair and the dedicated `--only clj-history` test carry the mutation check. No local `.clj_history` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Scala REPL history (`scala-history`). Per the Scala 2 REPL source (FileBackedHistory, verified 2026-12-15), the REPL's persistent history file defaults to `.scala_history` in the user's home directory, and the Scala 3 (dotty) scala(1) man page lists `~/.dotty_history` as the history of the lines entered in the REPL. Both files save typed lines verbatim, so a definition typed in a session such as `val dbPassword = "..."` leaves that secret in plaintext in the history file. No existing target reached either path. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on such a line at both paths (1 hit each), so no dedicated pattern was added. Fixtures plant a dummy password in fixture `.scala_history` and `.dotty_history` files; the new (`.scala_history`, `generic_assignment`) and (`.dotty_history`, `generic_assignment`) expected pairs and the dedicated `--only scala-history` test carry the mutation check. No local `.scala_history` or `.dotty_history` existed on kohaku-01, so the fixture layout is documentation-based. Extended 2026-12-16: the target now also scans `~/.scala_history_jline3`, the history file the current scala/scala REPL frontend source (ShellConfig.scala, verified 2026-12-16 via the GitHub API) sets to `$userHome/.scala_history_jline3`; fixtures and the dedicated test cover all three files, and the new (`.scala_history_jline3`, `generic_assignment`) expected pair carries the mutation check for the added path.
- New scan target: Presto CLI history (`presto-history`). Per the Presto release notes for release 0.208 (prestodb.io/docs/current/release/release-0.208.html, verified 2026-12-15), the CLI keeps a history file whose location the `PRESTO_HISTORY_FILE` environment variable can override; the default location is `~/.presto_history`, and the CLI keeps a history of previously used commands there. A `CREATE CATALOG name USING postgresql WITH ("connection-password" = '...')` statement typed in an interactive session — the dynamic catalog creation shape whose connector properties carry the backing store's password as a plaintext string literal — therefore leaves that password in plaintext in the history file. No existing target reached that path (the separate `trino-history` target covers the Trino CLI's `~/.trino_history` only). A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on such a line at that path (1 hit), so no dedicated pattern was added. Fixtures plant a dummy connection password in a fixture `.presto_history`; the new (`.presto_history`, `generic_assignment`) expected pair and the dedicated `--only presto-history` test carry the mutation check. No local `.presto_history` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Trino CLI history (`trino-history`). Per the Trino CLI documentation (trino.io/docs/current/client/cli.html, verified 2026-12-15), the `--history-file` option defaults to `~/.trino_history` (the `TRINO_HISTORY_FILE` environment variable can change it), and the CLI keeps a history of previously used commands there. A `CREATE CATALOG name USING postgresql WITH ("connection-password" = '...')` statement typed in an interactive session — the dynamic catalog creation shape whose connector properties carry the backing store's password as a plaintext string literal — therefore leaves that password in plaintext in the history file. No existing target reached that path. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on such a line at that path (1 hit), so no dedicated pattern was added. Fixtures plant a dummy connection password in a fixture `.trino_history`; the new (`.trino_history`, `generic_assignment`) expected pair and the dedicated `--only trino-history` test carry the mutation check. No local `.trino_history` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: legacy Docker credential file (`dockercfg`). Per the containers-auth.json(5) manual (verified 2026-12-14), the registry credential search path used by Podman / Buildah / Skopeo ends with `$HOME/.docker/config.json` and then `$HOME/.dockercfg`, the legacy Docker client credential file. It holds the same JSON shape as the modern config: an `auths` map whose entries store registry credentials as a base64-encoded `user:password` string in the `auth` field (encoding, not encryption). No existing target reached this file (the docker target covers only `~/.docker/config.json`, the podman target only `~/.config/containers/auth.json`). A pre-implementation probe confirmed the existing `docker_registry_auth` pattern fires on the `auth` entry, so no dedicated pattern was added. Fixtures plant a dummy auth value in a fixture `.dockercfg`; the new (`.dockercfg`, `docker_registry_auth`) expected pair and the dedicated `--only dockercfg` test carry the mutation check. No local `.dockercfg` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Couchbase Shell config (`cbsh`). Per the Couchbase Shell README (github.com/couchbaselabs/couchbase-shell, verified 2026-12-15), cbsh reads its configuration from the dotfile `~/.cbsh/config` (a TOML file whose `[[cluster]]` entries carry the cluster username and password in plaintext), and credentials can be split into a dedicated `credentials` file in the same `.cbsh` directory (`~/.cbsh/credentials`) in the same TOML format. No existing target reached `~/.cbsh`. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on the `password` entry of both files (1 hit each), so no dedicated pattern was added. Fixtures plant a dummy password in fixture `.cbsh/config` and `.cbsh/credentials` files; because their (basename, pattern) pairs (`config`, `generic_assignment`) and (`credentials`, `generic_assignment`) already exist via other fixtures, the mutation check is carried by the dedicated `--only cbsh` test, which fails when the target wiring is broken (same arrangement as the okteto target). No local `.cbsh` directory existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Okteto CLI context store (`okteto`). Per Okteto's Setup documentation (okteto.com/docs, verified 2026-12-15), the Okteto CLI stores its contexts in the `~/.okteto/context` folder in a file named `config.json` (`~/.okteto/context/config.json`): the downloadable context file is moved there and replaces the stored contexts, and a context created with `okteto context use <url> --token <token>` carries that Personal Access Token in plaintext JSON (the per-context `token` field). No existing target reached `~/.okteto`. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on the `token` entry (1 hit), so no dedicated pattern was added. Fixtures plant a dummy token in a fixture `.okteto/context/config.json`; because its (basename, pattern) pair (`config.json`, `generic_assignment`) already exists via other fixtures, the mutation check is carried by the dedicated `--only okteto` test, which fails when the target wiring is broken (same arrangement as the uv / ivy-credentials / hasura targets). No local `.okteto` directory existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Hasura CLI global config (`hasura`). Per the Hasura CLI v2 source (pkg.go.dev, github.com/hasura/graphql-engine/cli/v2, verified 2026-12-15), the CLI's global configuration lives in the `.hasura` directory under the home directory, in a file named `config.json` (`~/.hasura/config.json`), and the GlobalConfig object stored there is what the cloud login flow writes, carrying the Hasura Cloud access token in plaintext JSON (the `access_token` field). No existing target reached `~/.hasura`. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on the `access_token` entry (1 hit), so no dedicated pattern was added. Project-local `config.yaml` files are out of scope. Fixtures plant a dummy token in a fixture `.hasura/config.json`; because its (basename, pattern) pair (`config.json`, `generic_assignment`) already exists via other fixtures, the mutation check is carried by the dedicated `--only hasura` test, which fails when the target wiring is broken (same arrangement as the uv / ivy-credentials targets). No local `.hasura` directory existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Bun global config (`bunfig`). Per Bun's bunfig.toml documentation (verified 2026-12-15), a global bunfig can live at `$HOME/.bunfig.toml` or `$XDG_CONFIG_HOME/.bunfig.toml` (usually `~/.config/.bunfig.toml`), and its `[install]` registry and `[install.scopes]` entries can hold a private-registry token or username/password in plaintext (the documentation shows the literal forms alongside the `$variable` reference form, which stores nothing in the file). No existing target reached either global file. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on both the token and the password entries (2 hits), so no dedicated pattern was added. Project-local `bunfig.toml` files are out of scope. Fixtures plant dummy values in a fixture `.bunfig.toml`; the new (`.bunfig.toml`, `generic_assignment`) expected pair and the dedicated `--only bunfig` test carry the mutation check. No local `.bunfig.toml` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Dart pub (`dart-pub`). Per pub's cache-layout documentation (verified 2026-12-14), since Dart 2.15 pub stores its credentials in a platform-specific config dir (`~/.config/dart` on Linux, `~/Library/Application Support/dart` on macOS, `%APPDATA%/dart` on Windows) instead of the pub cache: `pub-credentials.json` holds the OAuth2 credentials for pub.dev publishing (accessToken / refreshToken) and `pub-tokens.json` holds the secret tokens `dart pub token add` stores per third-party hosted repository, both in plaintext JSON. No existing target reached the dart config dir. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on the accessToken and refreshToken entries of pub-credentials.json (2 hits) and on the token entries of pub-tokens.json, so no dedicated pattern was added. The pre-2.15 legacy `credentials.json` inside the pub cache and XDG_CONFIG_HOME overrides beyond the default `~/.config` form are out of scope. Fixtures plant dummy tokens in fixture `.config/dart/pub-credentials.json` and `.config/dart/pub-tokens.json`; the new (`pub-credentials.json`, `generic_assignment`) and (`pub-tokens.json`, `generic_assignment`) expected pairs and the dedicated `--only dart-pub` test carry the mutation check. No local dart config directory existed on kohaku-01 (no `~/.config/dart`), so the fixture layout is documentation-based.
- New scan target: uv (`uv`). Per uv's HTTP credentials documentation (verified 2026-12-14), credentials written by `uv auth login` are stored in a plaintext file in uv's state directory, `~/.local/share/uv/credentials/credentials.toml` on Unix, holding per-service username / password (and bearer token) entries. No existing target reached `~/.local/share/uv`. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on the `password = "..."` and `token = "..."` entries, so no dedicated pattern was added. The preview native (OS keyring) backend and `UV_CREDENTIALS_DIR` overrides are out of scope. Fixtures plant a dummy password in a fixture `.local/share/uv/credentials/credentials.toml`; because its (basename, pattern) pair (`credentials.toml`, `generic_assignment`) already exists via the devin fixture, the mutation check is carried by the dedicated `--only uv` test, which fails when the target wiring is broken. No local uv credentials directory existed on kohaku-01 (`~/.local/share/uv` holds only `tools/`), so the fixture layout is documentation-based.
- New scan target: Ivy credentials (`ivy-credentials`). Per the sbt Reference Manual's Publishing page (verified 2026-12-14), repository credentials are loaded from a properties file at `Path.userHome / ".ivy2" / ".credentials"` holding the realm, host, user and password keys in plaintext, and the manual's Proxy-Repositories page names `$HOME/.ivy2/.credentials` as the default `SBT_CREDENTIALS` / `sbt.boot.credentials` file. No existing target reached `~/.ivy2` (the sbt target covers the distinct `~/.sbt/.credentials`). A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on the `password=<redacted> entry, so no dedicated pattern was added. Credentials inline in an `ivysettings.xml` `<credentials>` element and custom credentials file locations are out of scope. Fixtures plant a dummy password in a fixture `.ivy2/.credentials`; because its (basename, pattern) pair (`.credentials`, `generic_assignment`) already exists via the sbt fixture, the mutation check is carried by the dedicated `--only ivy-credentials` test, which fails when the target wiring is broken. No local `.ivy2` directory existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Coursier (`coursier`). Per Coursier's official Credentials documentation (verified 2026-12-14), Coursier reads private-repository credentials from plaintext property files: by default `~/.config/coursier/credentials.properties` (`~/Library/Application Support/Coursier/credentials.properties` on macOS), plus any `.properties` files in the `credentials/` subdirectory next to it; entries are grouped by an arbitrary prefix with `prefix.password` holding the plaintext password. No existing target reached either location. A pre-implementation probe confirmed the existing `generic_assignment` pattern fires on the `prefix.password=...` entries (2 in the main file shape, 1 each in the subdirectory and macOS shapes), so no dedicated pattern was added. Alternate locations via `COURSIER_CREDENTIALS` / `--credential-file` and the Scala CLI config file are out of scope. Fixtures plant a dummy password in a fixture `credentials.properties` (two prefixes), a fixture `credentials/extra.properties` and a fixture macOS `credentials.properties`; the mutation check confirms the new (`credentials.properties`, `generic_assignment`) and (`extra.properties`, `generic_assignment`) expected pairs and the `--only coursier` check fail when the target wiring is broken. No local Coursier install existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: CrateDB crash history (`crash-history`). Per the crash source (crate/crash `command.py`, verified 2026-12-16), the CrateDB shell's default history file is `user_data_dir("Crate", "Crate") / "crash_history"` (`~/.local/share/Crate/crash_history` on Linux, `~/Library/Application Support/Crate/crash_history` on macOS, `%LOCALAPPDATA%/Crate/Crate/crash_history` on Windows); entered statements are persisted verbatim, so a `CREATE USER ... WITH (password = '...')` statement typed in a session leaves the password in plaintext there.
- New scan target: PARI/GP history (`gp-history`). Per the PARI/GP FAQ and the GP defaults documentation for `histfile` (verified 2026-12-16), gp keeps a history of all input commands in the file named by the `histfile` default, whose canonical gprc example is `~/.gp_history` (the default itself is undefined, so the file is opt-in); input lines are persisted verbatim, so a connection string with an embedded password or an API key assignment line typed in a session leaves the credential in plaintext there. Only the conventional `~/.gp_history` location is scanned.
- New scan target: GAP history (`gap-history`). Per the GAP reference manual (Chapter 6, section 6.9-2, verified 2026-12-16), the default command-line history file is `history` in the user's GAP root path `GAPInfo.UserGapRoot` (by default `~/.gap`, Chapter 3 section 3.2), or `~/.gap_hist` if that directory does not exist, and the history is saved and restored automatically by default; input lines are persisted verbatim, so a connection string with an embedded password or an `OPENAI_API_KEY = \"...\"` line typed in a session leaves the credential in plaintext in that file. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at this path and that ordinary GAP lines do not fire. Only the documented default locations are scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture `.gap_hist`; the mutation check confirms the new (`.gap_hist`, `database_connection_url`) and (`.gap_hist`, `generic_assignment`) expected pairs and the `--only gap-history` check fail when the target wiring is broken. No local GAP history file existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Gremlin Console history (`gremlin-history`). Per the apache/tinkerpop source (gremlin-console/src/main/groovy/org/apache/tinkerpop/gremlin/console/ConsoleFs.groovy, verified 2026-12-15), `ConsoleFs.HISTORY_FILE` is `new File(user.home, ".gremlin_groovy_history")`, and the console persists lines entered at the prompt there verbatim, so a connection string with an embedded password or an `OPENAI_API_KEY = \"...\"` assignment typed in a session leaves the credential in plaintext in that file. No existing target reached `~/.gremlin_groovy_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at this path and that ordinary traversal lines do not fire. Only the documented default location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture `.gremlin_groovy_history`; the mutation check confirms the new (`.gremlin_groovy_history`, `database_connection_url`) and (`.gremlin_groovy_history`, `generic_assignment`) expected pairs and the `--only gremlin-history` check fail when the target wiring is broken. No local `~/.gremlin_groovy_history` existed on kohaku-01, so the fixture layout is source-based.
- New scan target: Scilab history (`scilab-history`). Per the scilab(1) man page (FILES section, verified 2026-12-16), the history of commands is stored in `.history.scilab` inside SCIHOME, and SCIHOME is `~/.Scilab/<Scilab_version>` on Unix per Scilab's own SCIHOME documentation, so the history files live at `~/.Scilab/<version>/.history.scilab` (the version component varies, so every subdirectory of `~/.Scilab` is considered). Commands sent to the console are recorded verbatim by the history manager, so a connection string with an embedded password or an `api_key = "..."` assignment typed at the prompt leaves the credential in plaintext in that file. No existing target reached `~/.Scilab`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at this path. Only the documented default location is scanned (a `sethistoryfile` override is out of scope). Fixtures plant a dummy connection-string password and a dummy API key in a fixture `.history.scilab`; the mutation check confirms the new (`.history.scilab`, `database_connection_url`) and (`.history.scilab`, `generic_assignment`) expected pairs and the `--only scilab-history` check fail when the target wiring is broken. No local `~/.Scilab` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Leiningen REPL history (`lein-repl-history`). Per Leiningen's own source (src/leiningen/repl.clj, verified 2026-12-16), the REPL `:history-file` defaults to `repl-history` inside the Leiningen home (`~/.lein/repl-history`) when there is no project root, and lines typed at the prompt are stored exactly as entered, so a connection string with an embedded password or a `(def db-password "...")` definition leaves the credential in plaintext in that file. No existing target reached `~/.lein/repl-history` (the `leiningen` target covers `profiles.clj` and `credentials.clj` only). The scan reuses the existing `database_connection_url` and `fetchmail_password` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at this path. Only the home-level history path is scanned (the project-local `.lein-repl-history` and `:repl-options` overrides are out of scope). Fixtures plant a dummy connection-string password and a dummy password definition in a fixture repl-history; the mutation check confirms the new (`repl-history`, `database_connection_url`) and (`repl-history`, `fetchmail_password`) expected pairs and the `--only lein-repl-history` check fail when the target wiring is broken. No local `~/.lein/repl-history` existed on kohaku-01, so the fixture layout is source-based.
- New scan target: Leiningen (`leiningen`). Per Leiningen's Deploying Libraries guide (verified 2026-12-14), Leiningen keeps private-repository credentials in plaintext under `~/.lein`: the `:auth` profile in `~/.lein/profiles.clj` holds `:repository-auth` `:username` / `:password` pairs, and `~/.lein/credentials.clj` is the plaintext credentials map the guide tells the user to encrypt into `credentials.clj.gpg` and then delete, so a leftover plaintext copy is exactly the residue this tool exists to find. No existing target reached either file. A pre-implementation probe confirmed the only existing pattern that fires on the `:password "..."` shape is the unrelated `fetchmail_password`, so a dedicated `leiningen_credential` pattern was added for the `:password` / `:passphrase` string entries, path-guarded in scan_bytes to the two documented files. The encrypted `credentials.clj.gpg`, the `LEIN_HOME` override and `~/.lein/profiles.d/` fragments are out of scope. Fixtures plant a dummy password in a fixture `profiles.clj` (`:repository-auth` shape) and a fixture `credentials.clj`; the mutation check confirms the new (`profiles.clj`, `leiningen_credential`) and (`credentials.clj`, `leiningen_credential`) expected pairs and the `--only leiningen` check fail when the target wiring is broken. No local Leiningen install existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Hex (`hexpm`). Per the Hex team's own guidance (delete `~/.hex/hex.config` and re-run `mix hex.user auth` to re-login) and the hex_core CVE-2026-141265 advisory (files under `~/.hex/` or `~/.config/hex/` hold the globally stored Hex.pm OAuth token, verified 2026-12-14), Hex keeps the user's API key / OAuth token in its config file at `~/.hex/hex.config` or, in the XDG layout, `~/.config/hex/hex.config`. The file is an Erlang-term map (e.g. `#{api_key => <<"...">>}`). No existing target reached either file. A pre-implementation probe confirmed no existing pattern fires on the Erlang-term shape, so a dedicated `hexpm_credential` pattern was added for the `api_key` / `oauth_token` binary-string entries, path-guarded in scan_bytes to the two documented hex.config locations. Only the documented home-level files are scanned; HEX_HOME / HEX_CONFIG overrides are out of scope. Fixtures plant a dummy key in a fixture `.hex/hex.config` (api_key shape) and a fixture `.config/hex/hex.config` (oauth_token shape); the mutation check confirms the new (`hex.config`, `hexpm_credential`) expected pair and the `--only hexpm` check fail when the target wiring is broken. No local Hex install existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Yarn (`yarn`). Per Yarn's configuration documentation (verified 2026-12-14), Yarn keeps registry credentials in plaintext in the home directory: Yarn Classic reads `~/.yarnrc`, whose `npmAuthToken` setting holds the registry authentication token, and Yarn Berry (2+) reads `~/.yarnrc.yml`, whose `npmRegistries` / `npmScopes` entries hold the same token under `npmAuthToken`. No existing target reached either file (`~/.npmrc`, covered by the npm target, is a different file). The scan reuses the existing patterns; a pre-implementation probe confirmed `npm_token` fires on both the Classic `npmAuthToken "..."` line and the Berry YAML shape. Only the documented home-level files are scanned; project-local `.yarnrc` / `.yarnrc.yml` files are out of scope. Fixtures plant a dummy npm-shaped token in a fixture `.yarnrc` and `.yarnrc.yml`; the mutation check confirms the new (`.yarnrc`, `npm_token`) and (`.yarnrc.yml`, `npm_token`) expected pairs and the `--only yarn` check fail when the target wiring is broken. No local Yarn install existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: pnpm (`pnpm`). Per pnpm's authentication-settings and config documentation (verified 2026-12-14), pnpm keeps registry credentials in plaintext in its per-user config directory (`~/.config/pnpm` on Linux, `~/Library/Preferences/pnpm` on macOS, `~/AppData/Local/pnpm/config` on Windows): `pnpm login` and `pnpm config set` write the registry-scoped `_authToken` lines to `auth.ini` there, the global `config.yaml` in the same directory holds the tokens under its `_auth` setting (`authToken` fields), and the legacy global `rc` file uses the same `_authToken` line format. No existing target reached any of these files (`~/.npmrc`, covered by the npm target, is only pnpm's fallback). The scan reuses the existing patterns; a pre-implementation probe confirmed `npm_token` (plus `generic_assignment`) fires on the auth.ini, config.yaml and rc shapes. Only the documented default locations are scanned; PNPM_CONFIG_HOME / XDG_CONFIG_HOME overrides and project-local files are out of scope. Fixtures plant a dummy npm-shaped token in a fixture auth.ini and config.yaml; the mutation check confirms the new (`auth.ini`, `npm_token`) and (`config.yaml`, `npm_token`) expected pairs and the `--only pnpm` check fail when the target wiring is broken. No local pnpm install existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Ansible (`ansible`). Per Ansible's configuration documentation (GALAXY_TOKEN_PATH, verified 2026-12-14), the Galaxy access token file defaults to `~/.ansible/galaxy_token` and holds the bare token in plaintext with no key name; the token can instead sit as a `token = ...` line in the `[galaxy]` or `[galaxy_server.*]` section of `~/.ansible.cfg`, one of the config locations Ansible's documentation lists. No existing target reached either file. A pre-implementation probe confirmed no existing pattern fires on the bare galaxy_token file, so a dedicated `ansible_galaxy_token` pattern (a line consisting solely of a token-shaped string, path-guarded to `.ansible/galaxy_token`) was added for it, while the ansible.cfg token line is caught by the existing `generic_assignment` pattern. Only the documented default locations are scanned; GALAXY_TOKEN_PATH and ANSIBLE_CONFIG overrides and project-local ansible.cfg files are out of scope. Fixtures plant a dummy bare token in a fixture galaxy_token and a dummy token in a fixture .ansible.cfg; the mutation check confirms the new (`galaxy_token`, `ansible_galaxy_token`) and (`.ansible.cfg`, `generic_assignment`) expected pairs and the `--only ansible` check fail when the target wiring is broken. No local Ansible install existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Pry history (`pry-history`). Per the Pry project's customization wiki (verified 2026-12-14), `Pry.config.history_file` defaults to `~/.pry_history`, history saving defaults to on, and inputs are appended to that file as they are entered, so a connection string with an embedded password or an API key assigned to a variable typed at the Pry prompt leaves the credential in plaintext in that file. No existing target reached `~/.pry_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default filename at the home directory is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .pry_history; the mutation check confirms the new (`.pry_history`, `database_connection_url`) and (`.pry_history`, `generic_assignment`) expected pairs and the `--only pry-history` check fail when the target wiring is broken.
- New scan target: Yacas history (`yacas-history`). Per the Yacas function reference (HistorySize, verified 2026-12-16), when exiting, yacas saves the command line history to `~/.yacas_history` (by default only the last 50 lines), with inputs saved as entered, so a connection string with an embedded password or an API key assignment typed at the Yacas prompt leaves the credential in plaintext in that file. No existing target reached `~/.yacas_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn := "postgres://..."` line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary Yacas input does not fire. Only the documented default filename at the home directory is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .yacas_history; the mutation check confirms the new (`.yacas_history`, `database_connection_url`) and (`.yacas_history`, `generic_assignment`) expected pairs and the `--only yacas-history` check fail when the target wiring is broken.
- New scan target: Qalculate! qalc history (`qalc-history`). Per the qalc source (Qalculate/libqalculate src/qalc.cc, load_preferences/save_history, verified 2026-12-16), qalc reads and writes its readline history at `qalc.history` inside the local state directory (`$XDG_STATE_HOME/qalculate`, or `~/.local/state/qalculate` when unset), falling back to a legacy file of the same name in the local data directory (`~/.local/share/qalculate`) which it reads and moves when the state file does not exist, so a connection string with an embedded password or an API key assignment typed at the qalc prompt leaves the credential in plaintext in that file. No existing target reached either path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn = "postgres://..."` line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary qalc input does not fire. Only the two source-documented locations are scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture qalc.history; the mutation check confirms the new (`qalc.history`, `database_connection_url`) and (`qalc.history`, `generic_assignment`) expected pairs and the `--only qalc-history` check fail when the target wiring is broken.
- New scan target: CHICKEN Scheme csi history (`csi-history`). Per the CHICKEN manual (Using the interpreter) and the readline / breadline egg documentation (verified 2026-12-16), csi does not save history natively, but with the readline / breadline eggs the session history is installed to a file in the home directory: the documented gnu-readline example uses `~/.csi.history` (gnu-history-install-file-manager), and the breadline example and rlwrap csi use `~/.csi_history`, so a connection string with an embedded password or an API key assignment typed at the csi prompt leaves the credential in plaintext in that file. No existing target reached either path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn = \"postgres://...\"` line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Scheme input does not fire. Only the two documented home-directory locations are scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .csi_history; the mutation check confirms the new (`.csi_history`, `database_connection_url`) and (`.csi_history`, `generic_assignment`) expected pairs and the `--only csi-history` check fail when the target wiring is broken.
- New scan target: Gauche Scheme gosh history (`gosh-history`). Per the Gauche Users' Reference (Invoking Gosh and Interactive development, verified 2026-12-16), the gosh REPL saves its input history by default to `~/.gosh_history` (the `GAUCHE_HISTORY_FILE` environment variable can override the location), so a connection string with an embedded password or an API key assignment typed at the gosh prompt leaves the credential in plaintext in that file. No existing target reached that path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn = \"postgres://...\"` line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Scheme input does not fire. Only the documented default home-directory location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .gosh_history; the mutation check confirms the new (`.gosh_history`, `database_connection_url`) and (`.gosh_history`, `generic_assignment`) expected pairs and the `--only gosh-history` check fail when the target wiring is broken.
- New scan target: Hy REPL history (`hy-history`). Per Hy's own documentation (docs/env_var.rst in hylang/hy, verified 2026-12-16), `HY_HISTORY` is the path to which REPL input history will be saved and defaults to `~/.hy-history` (hy/completer.py loads and saves that file through readline), so a connection string with an embedded password or an API key assignment typed at the Hy prompt leaves the credential in plaintext in that file. No existing target reached that path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn = \"postgres://...\"` line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Hy input does not fire. Only the documented default home-directory location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .hy-history; the mutation check confirms the new (`.hy-history`, `database_connection_url`) and (`.hy-history`, `generic_assignment`) expected pairs and the `--only hy-history` check fail when the target wiring is broken.
- New scan target: Macaulay2 history (`macaulay2-history`). Per Macaulay2's own documentation (the "setting up Macaulay2" page and Core.m2 in Macaulay2/Macaulay2, verified 2026-12-16), the application directory is `.Macaulay2` in the user's home directory on Unix-based systems and `Library/Application Support/Macaulay2` on macOS, and a log of the user's inputs is stored in that directory in `history.m2` (Core.m2 sets up persistent history with readHistory/appendHistory whenever readline is enabled), so a connection string with an embedded password or an API key assignment typed at the M2 prompt leaves the credential in plaintext in that file. No existing target reached either path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn = \"postgres://...\"` line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Macaulay2 input does not fire. Only the documented application-directory locations are scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture history.m2; the mutation check confirms the new (`history.m2`, `database_connection_url`) and (`history.m2`, `generic_assignment`) expected pairs and the `--only macaulay2-history` check fail when the target wiring is broken.
- New scan target: Numbat history (`numbat-history`). Per Numbat's own source (sharkdp/numbat, numbat-cli/src/main.rs, get_history_path, verified 2026-12-16), unless the NUMBAT_HISTORY environment variable overrides it, the REPL history file is "history" inside a "numbat" folder under the platform data directory (the dirs crate's data_dir): ~/.local/share/numbat on Linux, ~/Library/Application Support/numbat on macOS and %APPDATA%\numbat on Windows, and the REPL loads that file on startup and appends every entered line to it, so a connection string with an embedded password or an API key assignment typed at the Numbat prompt leaves the credential in plaintext in that file. No existing target reached those paths. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `let dsn = \"postgres://...\"` line and the generic assignment pattern fires on a `let api_key = \"...\"` line, while ordinary Numbat expressions do not fire. Only the source-documented default locations are scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture history file under .local/share/numbat; the mutation check confirms the new (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs and the `--only numbat-history` check fail when the target wiring is broken.
- New scan target: Idris history (`idris-history`). Per the Idris changelog (the idris package on Hackage, verified 2026-12-16), the REPL stores a command history in `~/.idris/repl/history`, so a connection string with an embedded password or an API key assignment typed at the Idris prompt leaves the credential in plaintext in that file. No existing target reached that path (Idris 2's REPL has no persistent history of its own, per its FAQ; this is the original Idris layout). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn = "postgres://..."` line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary Idris input does not fire. Only the documented default location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture ~/.idris/repl/history (the (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs already exist from numbat-history, which shares the filename); the mutation check confirms those pairs and the `--only idris-history` check fail when the target wiring is broken.
- New scan target: gore history (`gore-history`). Per gore's own source (gore.go, homeDir() and the history handling in run(), verified 2026-12-16 via the motemen/gore repository), gore resolves its home as $GORE_HOME, else $XDG_DATA_HOME/gore, else ~/.gore, and reads and writes a readline history file named `history` directly inside it, so a connection string with an embedded password or an API key assignment typed at the gore prompt leaves the credential in plaintext in that file. No existing target reached those paths. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn := "postgres://..."` line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary Go input does not fire. Only the documented default locations (`~/.gore/history` and `~/.local/share/gore/history`) are scanned; $GORE_HOME overrides are out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture ~/.gore/history (the (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs already exist from numbat-history, which shares the filename); the mutation check confirms those pairs and the `--only gore-history` check fail when the target wiring is broken.
- New scan target: Gambit Scheme history (`gambit-history`). Per Gambit's own source (lib/_repl.scm, verified 2026-12-16 via the gambit/gambit repository), the gsi REPL resolves its history path as `(in-homedir ".gambit_history")`, i.e. `~/.gambit_history`, and reads its saved input history from there, so a connection string with an embedded password or an API key assignment typed at the gsi prompt leaves the credential in plaintext in that file. No existing target reached `~/.gambit_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line (both the `dsn = "..."` form and the Scheme `(define dsn "...")` form) and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary Scheme input does not fire. Only the documented default location (`~/.gambit_history`) is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .gambit_history; the mutation check confirms the new (`.gambit_history`, `database_connection_url`) and (`.gambit_history`, `generic_assignment`) expected pairs and the `--only gambit-history` check fail when the target wiring is broken.
- New scan target: Hilbish history (`hilbish-history`). Per Hilbish's own source (main.go, verified 2026-12-16 via the sammy-ette/Hilbish repository), the default history path is `filepath.Join(userDataDir, "hilbish", ".hilbish-history")`, where userDataDir is `$XDG_DATA_HOME` or `~/.local/share` on Linux/macOS and `os.UserConfigDir()` (`%AppData%`) on Windows, so a connection string with an embedded password or an API key assignment typed at the Hilbish prompt leaves the credential in plaintext in that file. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on an exported connection-string line and the generic assignment pattern fires on an exported `API_KEY` line, while ordinary shell commands do not fire. Only the documented default locations (`~/.local/share/hilbish/.hilbish-history` and `%AppData%/hilbish/.hilbish-history`) are scanned. Fixtures plant a dummy connection-string password and a dummy API key in fixture .hilbish-history files at both locations; the mutation check confirms the new (`.hilbish-history`, `database_connection_url`) and (`.hilbish-history`, `generic_assignment`) expected pairs and the `--only hilbish-history` check fail when the target wiring is broken.
- New scan target: OSH (Oils) history (`osh-history`). Per the Oils Getting Started documentation (release 0.18.0, verified 2026-12-16 via oilshell.org), the user creates `~/.local/share/oils` "for osh_history", i.e. the shell stores its command history in `~/.local/share/oils/osh_history`; older documentation (0.17.0 / 0.9.3) placed the file in the config directory (`~/.config/oils`, earlier `~/.config/oil`), so all three documented locations are scanned. A connection string with an embedded password or an API key assignment typed at the OSH prompt leaves the credential in plaintext in that file. No existing target reached any of these locations. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on an exported connection-string line and the generic assignment pattern fires on an exported `API_KEY` line, while ordinary shell commands do not fire. Fixtures plant a dummy connection-string password and a dummy API key in fixture osh_history files at all three locations; the mutation check confirms the new (`osh_history`, `database_connection_url`) and (`osh_history`, `generic_assignment`) expected pairs and the `--only osh-history` check fail when the target wiring is broken.
- New scan target: Ion history (`ion-history`). Per the Ion documentation (Command History, verified 2026-12-16 via doc.redox-os.org), Ion's history file is located by default in `$HOME/.local/share/ion/history`: at startup the history is read from the file given by HISTFILE (default `$HOME/.local/share/ion/history`), and when it exits the session's history is appended to that file, so a connection string with an embedded password or an API key assignment typed at the Ion prompt leaves the credential in plaintext in that file. No existing target reached that path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on an exported connection-string line and the generic assignment pattern fires on an exported `API_KEY` line, while ordinary shell commands do not fire. Only the documented default location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture ~/.local/share/ion/history (the (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs already exist from gore-history, which shares the filename); the mutation check confirms those pairs and the `--only ion-history` check fail when the target wiring is broken.
- New scan target: BaseX history (`basex-history`). Per the BaseX Documentation (Configuration, verified 2026-12-16 via docs.basex.org), BaseX maintains its configuration files in its home directory and `.basexhistory` contains the most recently entered commands; the Debian basex(1) manpage likewise lists the history file in the user home, and the documentation's home-directory fallback is a `basex` subdirectory in the user home directory, so a connection string with an embedded password or an API key assignment typed at the BaseX console leaves the credential in plaintext in that file. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary XQuery and command lines do not fire. Only the documented locations (`~/.basexhistory` and `~/basex/.basexhistory`) are scanned. Fixtures plant a dummy connection-string password and a dummy API key in fixture .basexhistory files at both locations; the mutation check confirms the new (`.basexhistory`, `database_connection_url`) and (`.basexhistory`, `generic_assignment`) expected pairs and the `--only basex-history` check fail when the target wiring is broken.
- New scan target: Rakudo history (`rakudo-history`). Per the Raku Documentation (Environment variables used by the raku command line, verified 2026-12-16 via docs.raku.org), `RAKUDO_HIST` specifies the location of the history file used by the line editor; the default is `~/.raku/rakudo-history`, and before Rakudo release 2020.02 the default was `~/.perl6/rakudo-history` (migrated automatically if the older file exists and the newer one does not), so a connection string with an embedded password or an API key assignment typed at the Raku REPL leaves the credential in plaintext in that file. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary Raku lines do not fire. Only the documented default locations (`~/.raku/rakudo-history` and `~/.perl6/rakudo-history`) are scanned. Fixtures plant a dummy connection-string password and a dummy API key in fixture rakudo-history files at both locations; the mutation check confirms the new (`rakudo-history`, `database_connection_url`) and (`rakudo-history`, `generic_assignment`) expected pairs and the `--only rakudo-history` check fail when the target wiring is broken.
- New scan target: litecli history (`litecli-history`). Per litecli's bundled liteclirc and config.py (dbcli/litecli, verified 2026-12-16 via the GitHub API), `history_file = default` resolves to `config_location() + "history"` — `~/.config/litecli/history` on Unix and `%USERPROFILE%\AppData\Local\dbcli\litecli\history` on Windows — and litecli saves every query entered at its prompt to that file verbatim, so a connection string with an embedded password or an API key assignment typed at the litecli prompt leaves the credential in plaintext in that file. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary queries do not fire. Only the documented default locations (`~/.config/litecli/history` and `~/AppData/Local/dbcli/litecli/history`) are scanned. Fixtures plant a dummy connection-string password and a dummy API key in fixture litecli history files at both locations; the mutation check confirms the (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs (already covered by other targets using the same file name) and the `--only litecli-history` check fail when the target wiring is broken.
- New scan target: aws-shell history (`aws-shell-history`). Per the aws-shell README (awslabs/aws-shell, verified 2026-12-16 via the GitHub API), the aws-shell records the commands you run and writes them to `~/.aws/shell/history` (the source builds that path with `FileHistory(build_config_file_path('history'))`, resolved by awsshell/utils.py to `~/.aws/shell/history` as a file), so a `--user-data` value holding a connection string with an embedded password or an API key assignment typed at the aws-shell prompt leaves the credential in plaintext in that file. The existing aws target covers `~/.aws/credentials`, `config` and the sso/cli caches, not the shell subtree, and no existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary aws-shell commands do not fire. Only the documented default location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture aws-shell history file; the mutation check confirms the (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs (already covered by other targets using the same file name) and the `--only aws-shell-history` check fail when the target wiring is broken.
- New scan target: osquery history (`osquery-history`). Per osquery's source (osquery/osquery, verified 2026-12-16 via the GitHub API), the interactive shell (osquery/devtools/shell.cpp) loads and saves its command history at `osqueryHomeDirectory() / ".history"`, and osquery/filesystem/filesystem.cpp resolves osqueryHomeDirectory() to `~/.osquery`, so a connection string with an embedded password in a string literal or an API key assignment typed at the osqueryi prompt leaves the credential in plaintext in `~/.osquery/.history`. No existing target reached this file (the tcsh target scans `~/.history` in the home directory itself, not the `.osquery` subdirectory). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary osqueryi queries do not fire. Only the documented default location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture osquery history file; the mutation check confirms the (`.history`, `database_connection_url`) and (`.history`, `generic_assignment`) expected pairs (already covered by the tcsh target, which uses the same file name) and the `--only osquery-history` check fail when the target wiring is broken.
- New scan target: bendsql history (`bendsql-history`). Per bendsql's source (databendlabs/bendsql, verified 2026-12-16 via the GitHub API), cli/src/session.rs `get_history_path()` builds the history path as `{HOME}/.bendsql_history` and the rustyline editor loads and saves it there, and cli/src/config.rs defaults `save_history` to true, so a connection string with an embedded password in a string literal or an API key assignment typed at the bendsql prompt leaves the credential in plaintext in `~/.bendsql_history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary bendsql queries do not fire. Only the documented default location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture bendsql history file; the mutation check confirms the new (`.bendsql_history`, `database_connection_url`) and (`.bendsql_history`, `generic_assignment`) expected pairs and the `--only bendsql-history` check fail when the target wiring is broken.
- New scan target: NebulaGraph console history (`nebula-history`). Per the nebula-console source (vesoft-inc/nebula-console, verified 2026-12-17 via the GitHub API), main.go builds the interactive history file path as path.Join(historyHome, ".nebula_history"), where historyHome is $HOME, and passes it to cli.NewiCli, which opens or creates that file, so a connection string with an embedded password in a string literal or an API key assignment typed at the nebula-console prompt leaves the credential in plaintext in `~/.nebula_history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary nGQL statements do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture nebula history file; the mutation check confirms the (`.nebula_history`, `database_connection_url`) and (`.nebula_history`, `generic_assignment`) expected pairs and the `--only nebula-history` check fail when the target wiring is broken.
- New scan target: Gel (EdgeDB) CLI history (`edgedb-history`). Per the Gel CLI source (geldata/gel-cli, verified 2026-12-17 via the GitHub API), src/prompt.rs builds the history file path as dirs::data_local_dir() joined with "edgedb" and "{name}.history", and create_editor loads the REPL history under the name "edgeql", so on Linux (data_local_dir = $XDG_DATA_HOME or `~/.local/share`) a connection string with an embedded password in a string literal or an API key assignment typed at the gel prompt leaves the credential in plaintext in `~/.local/share/edgedb/edgeql.history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary EdgeQL (SELECT 1; / SELECT User;) does not fire. Only the default location (XDG_DATA_HOME unset) is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Gel CLI history file; the mutation check confirms the (`edgeql.history`, `database_connection_url`) and (`edgeql.history`, `generic_assignment`) expected pairs and the `--only edgedb-history` check fail when the target wiring is broken.
- New scan target: Databricks SQL CLI history (`dbsqlcli-history`). Per the dbsqlcli source (databricks/databricks-sql-cli, verified 2026-12-17 via the GitHub API), dbsqlcli/dbsqlclirc sets the default `history_file` to `~/.dbsqlcli/history`, and dbsqlcli/main.py expands that config value and loads it with prompt_toolkit's FileHistory, so a connection string with an embedded password in a string literal or an API key assignment typed at the dbsqlcli prompt leaves the credential in plaintext in `~/.dbsqlcli/history`. No existing target reached this file (the databricks target reads ~/.databrickscfg only). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary SQL (SELECT 1; / SHOW TABLES;) does not fire. Only the documented default location is scanned; a history_file override in dbsqlclirc is out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture dbsqlcli history file; the mutation check confirms the (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs (already covered by other targets that use the same file name) and the `--only dbsqlcli-history` check fail when the target wiring is broken.
- New scan target: yash shell history (`yash-history`). Per the yash source (magicant/yash, verified 2026-12-17 via the GitHub API), share/initialization/common sets the default HISTFILE to `${XDG_STATE_HOME:-~/.local/state}/yash/history` when HISTFILE is unset and keeps the legacy `~/.yash_history` when that file already exists, and doc/params.txt documents HISTFILE as the pathname of the file the command history is saved in, so a connection string with an embedded password passed to a command or an API key assignment typed at the yash prompt leaves the credential in plaintext in those files. No existing target reached either file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string command line and the generic assignment pattern fires on an `OPENAI_API_KEY=\"...\"` line, while ordinary shell commands (ls -la / echo hello) do not fire. Only the two documented default locations are scanned; a HISTFILE override and a custom XDG_STATE_HOME are out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture yash history file; the mutation check confirms the new (`.yash_history`, `database_connection_url`) and (`.yash_history`, `generic_assignment`) expected pairs and the `--only yash-history` check fail when the target wiring is broken.
- New scan target: Apache Geode gfsh history (`gfsh-history`). Per the Apache Geode source (apache/geode, verified 2026-12-17 via the GitHub API), geode-gfsh GfshConfig.java defines HISTORY_FILE as a File named `.gfsh.history` in getHomeGemFireDirectory(), which returns user.home + "/.geode", and GfshHistory (a JLine DefaultHistory) persists the entered commands there, so a connection string with an embedded password or an API key assignment typed at the gfsh prompt leaves the credential in plaintext in `~/.geode/.gfsh.history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary gfsh commands (list members / status) do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture gfsh history file; the mutation check confirms the new (`.gfsh.history`, `database_connection_url`) and (`.gfsh.history`, `generic_assignment`) expected pairs and the `--only gfsh-history` check fail when the target wiring is broken.
- New scan target: Fauna shell history (`fauna-history`). Per the Fauna shell source (fauna/fauna-shell, verified 2026-12-17 via the GitHub API), src/lib/file-util.mjs initHistoryStorage() joins the home directory with `.fauna/history` (creating the directory and the file if needed), and src/commands/shell.mjs passes that file to shell.setupHistory(), so a connection string with an embedded password or an API key assignment typed at the Fauna shell leaves the credential in plaintext in `~/.fauna/history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Fauna shell commands (Database.all() / Collection.all()) do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Fauna shell history file; the mutation check confirms the new (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs and the `--only fauna-history` check fail when the target wiring is broken (the (`history`, ...) expected pairs are shared with the other history targets that use the same file name).
- New scan target: TypeDB admin client history (`typedb-admin-history`). Per the TypeDB source (typedb/typedb, verified 2026-12-17 via the GitHub API), admin/client/repl.rs defines HISTORY_FILE as `.typedb_admin_history` and history_path() joins it to the home directory, and run_interactive() builds a rustyline editor with auto_add_history(true) and loads the history from and saves it to that path with FileHistory, so a connection string with an embedded password or an API key assignment typed at the admin prompt leaves the credential in plaintext in `~/.typedb_admin_history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary admin commands (server status / server version) do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture TypeDB admin history file; the mutation check confirms the new (`.typedb_admin_history`, `database_connection_url`) and (`.typedb_admin_history`, `generic_assignment`) expected pairs and the `--only typedb-admin-history` check fail when the target wiring is broken.
- New scan target: csvq history (`csvq-history`). Per the csvq source (mithrandie/csvq, verified 2026-12-17 via the GitHub API), lib/option/default_env.go sets the default `interactive_shell.history_file` to `.csvq_history`, and the csvq documentation (docs/_posts/2006-01-02-command.md, History File section) says a relative history_file path is interpreted as a relative path from the home directory, so a connection string with an embedded password in a string literal or an API key assignment typed at the csvq prompt leaves the credential in plaintext in `~/.csvq_history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary csvq SQL (SELECT 1; / SELECT * FROM data.csv;) does not fire. Only the documented default location is scanned; a history_file override in the csvq environment is out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture csvq history file; the mutation check confirms the new (`.csvq_history`, `database_connection_url`) and (`.csvq_history`, `generic_assignment`) expected pairs and the `--only csvq-history` check fail when the target wiring is broken.
- New scan target: Turso Database shell history (`limbo-history`). Per the Turso source (tursodatabase/turso, verified 2026-12-17 via the GitHub API), cli/main.rs defines HISTORY_FILE as HOME_DIR.join(".limbo_history"), and the official Turso CLI documentation says command history is saved automatically to `~/.limbo_history`, so a connection string with an embedded password in a string literal or an API key assignment typed at the tursodb prompt leaves the credential in plaintext in `~/.limbo_history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary SQL (SELECT 1;) and shell commands (.tables) do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Turso shell history file; the mutation check confirms the (`.limbo_history`, `database_connection_url`) and (`.limbo_history`, `generic_assignment`) expected pairs and the `--only limbo-history` check fail when the target wiring is broken.
- New scan target: libgda gda-sql history (`gdasql-history`). Per the libgda source (GNOME/libgda, LIBGDA_6.0 branch, verified 2026-12-17 via the GitHub API), tools/base/base-tool-input.c builds the history file path as g_get_user_cache_dir() / "libgda" / BASE_TOOL_HISTORY_FILE and reads it on startup and saves it on exit with GNU readline history (the GDA_SQL_HISTFILE environment variable overrides the name and NO_HISTORY disables it), and tools/base/base-tool-defines.h defines BASE_TOOL_HISTORY_FILE as "gdadsl_history", so SQL entered at the gda-sql prompt is saved in plaintext in `~/.cache/libgda/gdadsl_history`; the gda-sql man page (tools/gda-sql.1.in) documents the default history file name as .gdasql_history, so `~/.gdasql_history` is scanned as the documented variant. No existing target reached either file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line for both file names, while ordinary SQL (SELECT 1;) and console commands (.tables) do not fire. Only the source-defined cache location and the man-page-documented home location are scanned. Fixtures plant a dummy connection-string password and a dummy API key in fixture gda-sql history files; the mutation check confirms the (`gdadsl_history`, `database_connection_url`), (`gdadsl_history`, `generic_assignment`) and (`.gdasql_history`, `database_connection_url`) expected pairs and the `--only gdasql-history` check fail when the target wiring is broken.
- New scan target: FoundationDB fdbcli history (`fdbcli-history`). Per the FoundationDB source (apple/foundationdb, verified 2026-12-17 via the GitHub API), fdbcli/fdbcli.cpp builds the history file path as joinPath(getUserHomeDirectory(), ".fdbcli_history") and loads it on startup and saves it on exit with linenoise (the --no-history option disables both), so a value holding a connection string with an embedded password or an API key assignment typed at the fdb> prompt leaves the credential in plaintext in `~/.fdbcli_history` (only lines containing writemode, expensive_data_check or unlock are withheld from the history). No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary fdbcli commands (status, get) do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture fdbcli history file; the mutation check confirms the (`.fdbcli_history`, `database_connection_url`) and (`.fdbcli_history`, `generic_assignment`) expected pairs and the `--only fdbcli-history` check fail when the target wiring is broken.
- New scan target: rqlite history (`rqlite-history`). Per the rqlite source (rqlite/rqlite, verified 2026-12-17 via the GitHub API), cmd/rqlite/history/paths.go sets the history filename to `.rqlite_history` and joins it with the user's home directory, and cmd/rqlite/history/file.go reads the history from and writes it to that file, so a connection string with an embedded password in a string literal or an API key assignment typed at the rqlite prompt leaves the credential in plaintext in `~/.rqlite_history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary SQL statements do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture rqlite history file; the mutation check confirms the (`.rqlite_history`, `database_connection_url`) and (`.rqlite_history`, `generic_assignment`) expected pairs and the `--only rqlite-history` check fail when the target wiring is broken.
- New scan target: mgconsole history (`mgconsole-history`). Per the mgconsole source (memgraph/mgconsole, verified 2026-12-16 via the GitHub API), src/utils/constants.hpp sets the default history directory to `~/.memgraph` and kHistoryFilename to `"client_history"`, and src/interactive.cpp loads the history from and saves it after each query to that file, so a connection string with an embedded password in a string literal or an API key assignment typed at the mgconsole prompt leaves the credential in plaintext in `~/.memgraph/client_history`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Cypher queries do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture mgconsole history file; the mutation check confirms the (`client_history`, `database_connection_url`) and (`client_history`, `generic_assignment`) expected pairs and the `--only mgconsole-history` check fail when the target wiring is broken.
- New scan target: OrientDB history (`orientdb-history`). Per the OrientDB source (orientechnologies/orientdb, verified 2026-12-16 via GitHub code search), core/src/main/java/com/orientechnologies/common/console/TTYConsoleReader.java defines HISTORY_FILE_NAME as ".orientdb_history", so the OrientDB console saves the entered commands to `~/.orientdb_history`, where a connection string with an embedded password in a string literal or an API key assignment typed at the console prompt leaves the credential in plaintext. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary OrientDB commands do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture OrientDB history file; the mutation check confirms the (`.orientdb_history`, `database_connection_url`) and (`.orientdb_history`, `generic_assignment`) expected pairs and the `--only orientdb-history` check fail when the target wiring is broken.
- New scan target: isql history (`isql-history`). Per the unixODBC source (lurcher/unixODBC, verified 2026-12-16 via GitHub code search), exe/isql.c builds the readline history path as $HOME/.isql_history, so the isql shell saves the entered statements to `~/.isql_history`, where a connection string with an embedded password in a string literal or an API key assignment typed at the isql prompt leaves the credential in plaintext. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary SQL statements do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture isql history file; the mutation check confirms the (`.isql_history`, `database_connection_url`) and (`.isql_history`, `generic_assignment`) expected pairs and the `--only isql-history` check fail when the target wiring is broken.
- New scan target: taos history (`taos-history`). Per TDengine's source (taosdata/TDengine, verified 2026-12-16 via GitHub code search), tools/shell/inc/shellInt.h defines SHELL_HISTORY_FILE as `.taos_history`, so the taos shell saves the entered statements to `~/.taos_history`, where a connection string with an embedded password in a string literal or an API key assignment typed at the taos shell prompt leaves the credential in plaintext. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary TDengine statements do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture taos history file; the mutation check confirms the (`.taos_history`, `database_connection_url`) and (`.taos_history`, `generic_assignment`) expected pairs and the `--only taos-history` check fail when the target wiring is broken.
- New scan target: LadybugDB shell history (`ladybug-history`). Per LadybugDB's source (ladybugdb/ladybug, verified 2026-12-17 via the GitHub API), tools/shell/shell_runner.cpp sets the history file name to `history.txt` and, when no history path flag is given and no `history.txt` exists in the current directory, resolves the history path to `{HOME}/.lbdb/history.txt`, where the shell loads and saves the entered commands, so a connection string with an embedded password in a string literal or an API key assignment typed at the Ladybug shell prompt leaves the credential in plaintext in `~/.lbdb/history.txt`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Cypher statements do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Ladybug history file; the mutation check confirms the (`history.txt`, `database_connection_url`) and (`history.txt`, `generic_assignment`) expected pairs (already covered by other targets using the same file name) and the `--only ladybug-history` check fail when the target wiring is broken.
- New scan target: Accumulo shell history (`accumulo-history`). Per Apache Accumulo's source (apache/accumulo, verified 2026-12-17 via the GitHub API), shell/src/main/java/org/apache/accumulo/shell/Shell.java defines HISTORY_DIR_NAME as `.accumulo` and HISTORY_FILE_NAME as `shell_history.txt` and sets the JLine history file to `~/.accumulo/shell_history.txt`, where the shell loads and saves the entered commands in plaintext, so a connection string with an embedded password in a string literal or an API key assignment typed at the Accumulo shell prompt leaves the credential in plaintext in `~/.accumulo/shell_history.txt`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Accumulo shell commands do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Accumulo shell history file; the mutation check confirms the (`shell_history.txt`, `database_connection_url`) and (`shell_history.txt`, `generic_assignment`) expected pairs and the `--only accumulo-history` check fail when the target wiring is broken.
- New scan target: radian history (`radian-history`). Per radian's README (randy3k/radian, verified 2026-12-17 via GitHub code search), the option `radian.global_history_file` defaults to `~/.radian_history`, the file where the radian R console saves the R commands entered at its prompt in plaintext as entered, so a connection string with an embedded password in a string literal or an API key assignment typed at the radian prompt leaves the credential in plaintext in `~/.radian_history`. No existing target reached this file (the r-history target scans `~/.Rhistory`, a different file). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary R commands do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture radian history file; the mutation check confirms the (`.radian_history`, `database_connection_url`) and (`.radian_history`, `generic_assignment`) expected pairs and the `--only radian-history` check fail when the target wiring is broken.
- New scan target: Croissant history (`croissant-history`). Per Croissant's README (giann/croissant, verified 2026-12-17 via the GitHub API), Croissant manages two history files: one for the REPL (`~/.croissant_history`) and one for the debugger (`~/.croissant_debugger_history`), where Lua lines entered at the prompt are saved in plaintext as entered, so a connection string with an embedded password in a string literal or an API key assignment typed at the Croissant prompt leaves the credential in plaintext in those files. No existing target reached either file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary Lua commands do not fire. Only the documented default home locations are scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Croissant REPL history file and a dummy connection-string password in a fixture debugger history file; the mutation check confirms the (`.croissant_history`, `database_connection_url`), (`.croissant_history`, `generic_assignment`) and (`.croissant_debugger_history`, `database_connection_url`) expected pairs and the `--only croissant-history` check fail when the target wiring is broken.
- New scan target: FRRouting vtysh history (`vtysh-history`). Per the FRRouting source (FRRouting/frr, vtysh/vtysh_main.c, verified 2026-12-17 via the GitHub API), vtysh sets up its readline history file as `~/.history_frr` in the user's home directory by default (overridable with the VTYSH_HISTFILE environment variable or the -H/--histfile option), where commands entered at the vtysh prompt are saved in plaintext as entered, so a BGP `neighbor <ip> password <secret>` command or an `enable password <secret>` command typed at the vtysh prompt leaves the secret in plaintext in that file. No existing target reached it. The scan reuses the existing `fetchmail_password` pattern; a pre-implementation probe confirmed that pattern fires on both such lines (1 hit each), while ordinary vtysh commands (show / configure / router) do not fire. Only the documented default home location is scanned. Fixtures plant a dummy BGP neighbor password and a dummy enable password in a fixture vtysh history file; the mutation check confirms the (`.history_frr`, `fetchmail_password`) expected pair and the `--only vtysh-history` check fail when the target wiring is broken.
- New scan target: J jconsole history (`j-history`). Per the J Wiki guide "Guides/jconsole" (wiki.jsoftware.com, verified 2026-12-17), Unix jconsole uses editline: the input history from previous sessions is loaded from the file `~/.jhistory` (if it exists) when jconsole starts, and the new input lines are added to that plain text file on exit, so a J sentence typed in a session that embeds a credential (for example a database connection URL assigned with the `=:` copula) leaves that secret in plaintext in that file. No existing target reached it. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the connection URL pattern fires on a J-syntax connection URL line and the generic assignment pattern fires on an api_key assignment line (1 hit each), while ordinary J lines do not fire. Only the documented Unix default home location is scanned. Fixtures plant a dummy connection password and a dummy api key in a fixture J history file; the mutation check confirms the (`.jhistory`, `database_connection_url`) and (`.jhistory`, `generic_assignment`) expected pairs and the `--only j-history` check fail when the target wiring is broken.
- New scan target: Ansible console history (`ansible-console-history`). Per the ansible/ansible source (lib/ansible/cli/console.py, verified 2026-12-17 via the GitHub API), ansible-console sets its readline history file to `~/.ansible-console_history`, reads it at startup and registers `readline.write_history_file` for it at exit, so every command typed in that REPL is saved in plaintext in that file; an ad-hoc command embedding a credential (for example a shell task calling psql with a database connection URL, or an api_key assignment) therefore leaves that secret in plaintext there. No existing target reached it (the ansible target covers `~/.ansible/galaxy_token` and `ansible.cfg`, a different location). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the connection URL pattern fires on an ad-hoc connection-URL line and the generic assignment pattern fires on an api_key assignment line (1 hit each), while ordinary console commands do not fire. Only the source-defined default home location is scanned. Fixtures plant a dummy connection password and a dummy api key in a fixture ansible-console history file; the mutation check confirms the (`.ansible-console_history`, `database_connection_url`) and (`.ansible-console_history`, `generic_assignment`) expected pairs and the `--only ansible-console-history` check fail when the target wiring is broken.
- New scan target: Metasploit history (`msf-history`). Per the Metasploit Framework source (rapid7/metasploit-framework, lib/msf/base/config.rb, verified 2026-12-17 via the GitHub API), the framework config root defaults to `~/.msf4`, `history_file` is `<config root>/history` and `meterpreter_history` is `<config root>/meterpreter_history`, where console commands are persisted in plaintext as entered, so a `db_connect` line carrying a database connection URL with an embedded password, or an API key assignment typed at the console, leaves the credential in plaintext in `~/.msf4/history`. No existing target reached these files. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `db_connect postgresql://...` line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary console commands do not fire. Only the documented default home locations are scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Metasploit history file; the mutation check confirms the (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs (already covered by other targets using the same file name) and the `--only msf-history` check fail when the target wiring is broken.
- New scan target: less history (`less-history`). Per the less man page (`LESSHISTFILE`, verified 2026-12-17), less remembers search commands and shell commands between invocations in a history file whose default location on Unix is `~/.lesshst` (or `$XDG_DATA_HOME/lesshst`), in plaintext with entries stored as entered, so a shell command run from less (the `!` command) that invokes a database client with a connection string with an embedded password, or a search for a line carrying an API key assignment, leaves the credential in plaintext in `~/.lesshst`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `!psql postgres://...` shell-history line and the generic assignment pattern fires on an `api_key = \"...\"` search-history line, while ordinary search strings do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture less history file; the mutation check confirms the (`.lesshst`, `database_connection_url`) and (`.lesshst`, `generic_assignment`) expected pairs and the `--only less-history` check fail when the target wiring is broken.
- New scan target: Vim viminfo (`viminfo`). Per Vim's documentation (`:help viminfo`, verified 2026-12-17), Vim writes the command-line history, the search string history, the input-line history and the contents of registers to the viminfo file at the default location `~/.viminfo` in plaintext, with history entries stored as entered, so a shell escape running a database client with a connection string with an embedded password, a `:let` assignment of an API key, or a credential-bearing line yanked or deleted into a register leaves the credential in plaintext in `~/.viminfo`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `:!psql postgres://...` command-history line and the generic assignment pattern fires on a `:let api_key = \"...\"` line, while ordinary Ex commands (`:wq`, `:set number`) do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture viminfo file; the mutation check confirms the (`.viminfo`, `database_connection_url`) and (`.viminfo`, `generic_assignment`) expected pairs and the `--only viminfo` check fail when the target wiring is broken.
- New scan target: kuzu history (`kuzu-history`). Per Kuzu's source (kuzudb/kuzu, verified 2026-12-16 via the GitHub API), tools/shell/shell_runner.cpp sets the history file name to `history.txt` and, when no `history.txt` exists in the current directory and no history path flag is given, resolves the history path to `{HOME}/.kuzu/history.txt`, where the shell loads and saves the entered commands, so a connection string with an embedded password in a string literal or an API key assignment typed at the Kuzu shell prompt leaves the credential in plaintext in `~/.kuzu/history.txt`. No existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Cypher statements do not fire. Only the documented default home location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Kuzu history file; the mutation check confirms the (`history.txt`, `database_connection_url`) and (`history.txt`, `generic_assignment`) expected pairs (already covered by other targets using the same file name) and the `--only kuzu-history` check fail when the target wiring is broken.
- New scan target: athenacli history (`athenacli-history`). Per athenacli's bundled athenaclirc (dbcli/athenacli, verified 2026-12-16 via the GitHub API), the default `history_file` is `~/.athenacli/history`, and athenacli saves every query entered at its prompt to that file verbatim, so a connection string with an embedded password or an API key assignment typed at the athenacli prompt leaves the credential in plaintext in that file. No existing target reached that location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary queries do not fire. Only the documented default location (`~/.athenacli/history`) is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture athenacli history file; the mutation check confirms the (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs (already covered by other targets using the same file name) and the `--only athenacli-history` check fail when the target wiring is broken.
- New scan target: sqsh history (`sqsh-history`). Per the sqsh(1) man page (sqsh 2.5, verified 2026-12-16), when the $histsave variable is True and sqsh runs interactively, its history buffer (the batches entered at the prompt) is written to `$HOME/.sqsh_history` on exit and read back at the next interactive start, so a connection string with an embedded password in a string literal or an API key assignment typed at the sqsh prompt leaves the credential in plaintext in that file. The existing sybase-isql target covers the vendor isql client, not sqsh, and no existing target reached this file. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary SQL does not fire. Only the documented default location is scanned; a $history variable override is out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .sqsh_history file; the mutation check confirms the new (`.sqsh_history`, `database_connection_url`) and (`.sqsh_history`, `generic_assignment`) expected pairs and the `--only sqsh-history` check fail when the target wiring is broken.
- New scan target: lftp history (`lftp-history`). Per the lftp man page (lavv17/lftp `doc/lftp.1`, verified 2026-12-16), the setting `cmd:save-rl-history` makes lftp save its readline history on exit to `~/.local/share/lftp/rl_history` (legacy: `~/.lftp/rl_history`), so an `open` command with a password in the URL userinfo (`open ftp://user:password@host/path`) leaves the credential in plaintext in that file. The existing lftp target reached the bookmarks files only. The scan reuses the existing `lftp_password` and `generic_assignment` patterns; a pre-implementation probe confirmed the lftp password pattern fires on such an open line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary lftp commands do not fire. Only the documented default locations are scanned. Fixtures plant a dummy open-line password and a dummy API key in fixture rl_history files at both locations; the mutation check confirms the new (`rl_history`, `lftp_password`) and (`rl_history`, `generic_assignment`) expected pairs and the `--only lftp-history` check fail when the target wiring is broken.
- New scan target: Babashka history (`babashka-history`). Per the Babashka book (book.babashka.org, verified 2026-12-16), the Babashka REPL uses JLine for line editing and provides persistent history across sessions, saved to `~/.bb_repl_history` by default (the `BABASHKA_REPL_HISTORY` environment variable customizes the location), so a connection string with an embedded password or an API key assignment typed at the Babashka REPL leaves the credential in plaintext in that file. No existing target reached that location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary Clojure expressions do not fire. Only the documented default location (`~/.bb_repl_history`) is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .bb_repl_history file; the mutation check confirms the new (`.bb_repl_history`, `database_connection_url`) and (`.bb_repl_history`, `generic_assignment`) expected pairs and the `--only babashka-history` check fail when the target wiring is broken.
- New scan target: vcli history (`vcli-history`). Per vcli's bundled vclirc (dbcli/vcli, verified 2026-12-16 via the GitHub API), the default `history_file` is `~/.vcli-history`, and vcli's main.py hands that path to prompt_toolkit's FileHistory, so vcli saves every query entered at its prompt to that file verbatim and a connection string with an embedded password or an API key assignment typed at the vcli prompt leaves the credential in plaintext in that file. No existing target reached that location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a connection-string line and the generic assignment pattern fires on an `api_key = "..."` line, while ordinary queries do not fire. Only the documented default location (`~/.vcli-history`) is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture vcli history file; the mutation check confirms the new (`.vcli-history`, `database_connection_url`) and (`.vcli-history`, `generic_assignment`) expected pairs and the `--only vcli-history` check fail when the target wiring is broken.
- New scan target: Singular history (`singular-history`). Per the Singular manual (section 3.1.5, "Editing input", verified 2026-12-16), when Singular can load the GNU Readline library the input history is stored across sessions using the file given in the SINGULARHIST environment variable, and if SINGULARHIST is not set ".singularhistory" is used, so a connection string with an embedded password or an API key assignment typed at the Singular prompt leaves the credential in plaintext in that file. No existing target reached that path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn = \"postgres://...\"` line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Singular statements do not fire. Only the documented default home-directory location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .singularhistory; the mutation check confirms the new (`.singularhistory`, `database_connection_url`) and (`.singularhistory`, `generic_assignment`) expected pairs and the `--only singular-history` check fail when the target wiring is broken.
- New scan target: Apache Pig Grunt history (`pig-history`). Per Apache Pig's own source (apache/pig, src/org/apache/pig/Main.java, verified 2026-12-16), the interactive Grunt shell sets its JLine history file to the HISTORYFILE constant ".pig_history" under the user's home directory, and ASF Jira PIG-5159 likewise refers to the pig history file as ~/.pig_history, so a connection string with an embedded password or an API key assignment typed at the grunt> prompt leaves the credential in plaintext in that file. No existing target reached that path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a `dsn = \"postgres://...\"` line and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary Pig Latin statements do not fire. Only the documented default home-directory location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .pig_history; the mutation check confirms the new (`.pig_history`, `database_connection_url`) and (`.pig_history`, `generic_assignment`) expected pairs and the `--only pig-history` check fail when the target wiring is broken.
- New scan target: ksqlDB CLI history (`ksql-history`). Per the ksqlDB CLI source (confluentinc/ksql, ksqldb-cli/src/main/java/io/confluent/ksql/cli/console/Console.java, verified 2026-12-16 via the GitHub API), the command history file path is the `history-file` system property, defaulting to the user's home directory plus `/.ksql-history`, and the JLine-based console (JLineReader.java in the same package) saves every entered line to that file (HISTORY_IGNORE_SPACE is set to false, so even space-prefixed lines are kept), so a connection URL with an embedded password or an API key assignment typed or pasted at the ksql prompt leaves the credential in plaintext in that file. No existing target reached that path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed the database connection URL pattern fires on a line carrying a `postgres://user:password@host/db` URL and the generic assignment pattern fires on an `api_key = \"...\"` line, while ordinary ksql statements do not fire. Only the documented default location is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .ksql-history; the mutation check confirms the new (`.ksql-history`, `database_connection_url`) and (`.ksql-history`, `generic_assignment`) expected pairs and the `--only ksql-history` check fail when the target wiring is broken.
- New scan target: SQLite CLI history (`sqlite-history`). Per the sqlite3(1) man page's HISTORY FILE section (verified 2026-12-14), the sqlite3 shell may save interactively entered SQL statements and meta-commands to a history file: `${XDG_STATE_HOME}/sqlite_history` (default `~/.local/state/sqlite_history`), with `~/.sqlite_history` as the fallback when the selected file does not exist, so a database opened through a URI carrying a password at the prompt leaves the credential in plaintext in one of those files. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. The `SQLITE_HISTORY` override is out of scope. Fixtures plant a dummy connection-string password and a dummy URI password parameter in both fixture history files; the mutation check confirms the new (`sqlite_history`, `database_connection_url`), (`sqlite_history`, `generic_assignment`), (`.sqlite_history`, `database_connection_url`) and (`.sqlite_history`, `generic_assignment`) expected pairs and the `--only sqlite-history` check fail when the target wiring is broken.
- New scan target: fish shell history (`fish-history`). Per the fish history(1) manual page's "Customizing the name of the history file" section (verified 2026-12-14), by default interactive commands are logged to `$XDG_DATA_HOME/fish/fish_history` (typically `~/.local/share/fish/fish_history`) in plaintext exactly as entered, so a command that sets an environment variable to a connection string with an embedded password, or to an API key, leaves the credential in plaintext in that file. No existing target reached that location. The scan reuses the existing `database_connection_url` and `openai_api_key` patterns; a pre-implementation probe confirmed those are the patterns that fire on fish-format history lines. Only the documented default location is scanned (named history sessions via the `fish_history` variable are out of scope). Fixtures plant a dummy connection-string password and a dummy OpenAI-style API key in a fixture fish_history in the documented `- cmd:` entry format; the mutation check confirms the new (`fish_history`, `database_connection_url`) and (`fish_history`, `openai_api_key`) expected pairs and the `--only fish-history` check fail when the target wiring is broken.
- New scan target: Nushell history (`nushell-history`). Per Nushell's own source for the $nu constant (nu-protocol, verified 2026-12-14), $nu.history-path is the history file inside the Nushell config directory -- history.txt for the plaintext history file_format and history.sqlite3 for the sqlite format -- and the config directory is the platform config dir plus "nushell" (~/.config/nushell on Linux, ~/Library/Application Support/nushell on macOS), so interactive commands are recorded there exactly as entered; a command that sets an environment variable to a connection string with an embedded password or to an API key therefore leaves the credential in plaintext in that file. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default locations are scanned; a user-relocated history path is out of scope. Fixtures plant a dummy connection-string password and a dummy API key in fixture history.txt and history.sqlite3 files; the mutation check confirms the new (`history.txt`, `database_connection_url`), (`history.txt`, `generic_assignment`), (`history.sqlite3`, `database_connection_url`) and (`history.sqlite3`, `generic_assignment`) expected pairs and the `--only nushell-history` check fail when the target wiring is broken.
- New scan target: Elvish history (`elvish-history`). Per the Elvish reference documentation for the elvish command (the "Database file" section, verified 2026-12-14), Elvish in interactive mode uses a database file to keep command and directory history: on UNIX (including macOS) it is `$XDG_STATE_HOME/elvish/db.bolt`, defaulting to `~/.local/state/elvish/db.bolt`, and on Windows `%LocalAppData%\elvish\db.bolt`. Command entries are stored there as the exact text typed at the prompt, so a connection string with an embedded password passed to `set-env`, or an API key assigned to a variable, leaves the credential in that file. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default locations are scanned; the legacy `~/.elvish/db` file and a `-db` override are out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture db.bolt; the mutation check confirms the new (`db.bolt`, `database_connection_url`) and (`db.bolt`, `generic_assignment`) expected pairs and the `--only elvish-history` check fail when the target wiring is broken.
- New scan target: tcsh history (`tcsh-history`). Per the tcsh(1) manual page (the histfile and savehist shell variables, verified 2026-12-14), tcsh keeps its command history list in the file named by histfile, which defaults to `~/.history` when histfile is unset: a login shell loads that file at startup and, when savehist is set, saves the history list back to it before exiting. Commands are stored there as the text typed at the prompt, so a connection string with an embedded password passed to `setenv`, or an API key assigned with `set`, leaves the credential in that file. No existing target reached `~/.history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default location is scanned; a histfile override is out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture `.history`; the mutation check confirms the new (`.history`, `database_connection_url`) and (`.history`, `generic_assignment`) expected pairs and the `--only tcsh-history` check fail when the target wiring is broken.
- New scan target: Bash history (`bash-history`). Per the GNU Bash Reference Manual (the Bash History Facilities section, verified 2026-12-14), Bash initializes the history list at startup by reading the file named by the HISTFILE variable, whose default is `~/.bash_history`, and when a shell with history enabled exits it copies the last $HISTSIZE entries from the history list back to that file. Commands are stored there as the text typed at the prompt, so a connection string with an embedded password passed to `export`, or an API key assigned with `export`, leaves the credential in that file. No existing target reached `~/.bash_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default location is scanned; a HISTFILE override is out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture `.bash_history`; the mutation check confirms the new (`.bash_history`, `database_connection_url`) and (`.bash_history`, `generic_assignment`) expected pairs and the `--only bash-history` check fail when the target wiring is broken.
- New scan target: Zsh history (`zsh-history`). Per the zsh documentation (the zshparam manual page's HISTFILE entry and the zshoptions EXTENDED_HISTORY entry, verified 2026-12-14), zsh saves the history to the file named by HISTFILE, which defaults to `$ZDOTDIR/.zsh_history`, and ZDOTDIR in turn defaults to `$HOME`, so the default location is `~/.zsh_history`. Commands are stored there as the text typed at the prompt (with EXTENDED_HISTORY each line is prefixed with `: <begin>:<elapsed>;`), so a connection string with an embedded password passed to `export`, or an API key assigned with `export`, leaves the credential in that file. No existing target reached `~/.zsh_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines, in both the plain and the EXTENDED_HISTORY formats. Only the documented default location is scanned; HISTFILE and ZDOTDIR overrides are out of scope. Fixtures plant a dummy connection-string password and a dummy API key (the latter on an EXTENDED_HISTORY prefixed line) in a fixture `.zsh_history`; the mutation check confirms the new (`.zsh_history`, `database_connection_url`) and (`.zsh_history`, `generic_assignment`) expected pairs and the `--only zsh-history` check fail when the target wiring is broken. No local .zsh_history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: xonsh history (`xonsh-history`). Per the xonsh documentation (the History tutorial and the xonsh.history.json / xonsh.history.sqlite API docs, verified 2026-12-14), xonsh keeps its command history under `$XONSH_DATA_DIR`, which defaults to the xonsh directory inside `$XDG_DATA_HOME` (typically `~/.local/share/xonsh`): the JSON backend stores one file per session at `history_json/xonsh-{sessionid}.json` (older versions placed the `xonsh-{sessionid}.json` files directly in the data directory), and the SQLite backend stores a single `xonsh-history.sqlite` file there. Commands are stored as the exact text typed at the prompt, so a connection string with an embedded password passed at the xonsh prompt, or an API key assigned to a variable, leaves the credential in those files. No existing target reached any of those locations. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default locations are scanned; a relocated `XONSH_DATA_DIR` or `XONSH_HISTORY_FILE` is out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture `xonsh-fixture0000.json` and a fixture `xonsh-history.sqlite`; the mutation check confirms the new (`xonsh-fixture0000.json`, `database_connection_url`), (`xonsh-fixture0000.json`, `generic_assignment`), (`xonsh-history.sqlite`, `database_connection_url`) and (`xonsh-history.sqlite`, `generic_assignment`) expected pairs and the `--only xonsh-history` check fail when the target wiring is broken.
- New scan target: PowerShell history (`powershell-history`). Per Microsoft's PowerShell documentation (verified 2026-12-14), PSReadLine saves the interactive command history to a per-host file named `ConsoleHost_history.txt`: on Linux and macOS under `~/.local/share/powershell/PSReadLine`, and on Windows under `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine` (Windows PowerShell 5.1) and `%APPDATA%\Microsoft\PowerShell\PSReadLine` (PowerShell 7). Every command typed at the prompt is appended there in plaintext, so a connection string with an embedded password assigned to an environment variable, or an API key assigned to a variable, leaves the credential in that file. No existing target reached any of those locations. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default locations are scanned; a `HistorySavePath` moved with `Set-PSReadLineOption` and non-console hosts are out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture ConsoleHost_history.txt; the mutation check confirms the new (`ConsoleHost_history.txt`, `database_connection_url`) and (`ConsoleHost_history.txt`, `generic_assignment`) expected pairs and the `--only powershell-history` check fail when the target wiring is broken.
- New scan target: IPython history (`ipython-history`). Per IPython's HistoryAccessor source and documentation (verified 2026-12-14), the HistoryManager `hist_file` defaults to `history.sqlite` inside the IPython profile directory, whose default is `~/.ipython/profile_default`, and every input line executed in a session is stored in that database, so a connection string with an embedded password or an API key assigned to a variable typed at the IPython prompt leaves the credential in that file. No existing target reached `~/.ipython/profile_default/history.sqlite`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default profile location is scanned; custom profiles and a relocated `hist_file` are out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture history.sqlite; the mutation check confirms the new (`history.sqlite`, `database_connection_url`) and (`history.sqlite`, `generic_assignment`) expected pairs and the `--only ipython-history` check fail when the target wiring is broken.
- New scan target: Chez Scheme history (`chez-history`). Per the Chez Scheme User's Guide and the scheme(1) manual page (verified 2026-12-16), the expression editor maintains a history of expressions typed during and across sessions, saved across sessions by default in `$HOME/.chezscheme_history` (changeable via the `CHEZSCHEME_HISTORY` environment variable or the `--eehistory` option), exactly as entered, so an expression carrying a connection string with an embedded password or a shell command string carrying an API key assignment leaves the credential in plaintext in that file. No existing target reached `~/.chezscheme_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at this path. Only the documented default history path is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .chezscheme_history; the mutation check confirms the new (`.chezscheme_history`, `database_connection_url`) and (`.chezscheme_history`, `generic_assignment`) expected pairs and the `--only chez-history` check fail when the target wiring is broken. No local .chezscheme_history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Racket Readline history (`racket-history`). Per the Racket Readline documentation (verified 2026-12-16), the Readline history is stored across invocations in Racket's preferences file, and per the `find-system-path` documentation that file is `racket-prefs.rktd` on Unix and Windows and `org.racket-lang.prefs.rktd` on Mac OS, in the preferences directory — `~/.config/racket/` on Unix (with `~/.racket/` used instead when the config directory does not exist but a `.racket` directory does), `~/Library/Preferences/` on Mac OS and `%APPDATA%/Racket/` on Windows — holding a symbol-keyed association list with the entered REPL lines stored as plain strings, so a line carrying a connection string with an embedded password or an API key assignment leaves the credential in plaintext in that file. No existing target reached these files. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at those paths. Fixtures plant a dummy connection-string password and a dummy API key in a fixture preferences file; the dedicated `--only racket-history` test carries the mutation check, failing when the target wiring is broken. No local Racket preferences existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Erlang shell history (`erlang-history`). Per the Erlang/OTP kernel application documentation (verified 2026-12-16), when the kernel parameter `shell_history` is enabled the Erlang shell logs its history to disk between usages of `erl`, and `shell_history_path` defaults to the user's cache directory as returned by `filename:basedir(user_cache, "erlang-history")` — `~/.cache/erlang-history/` on Linux, `~/Library/Caches/erlang-history/` on macOS and `%LOCALAPPDATA%/erlang-history/` on Windows — in rotating log files named `erlang-shell-log.<n>` holding the entered lines as typed (the same history also backs the Elixir IEx shell), so a line carrying a connection string with an embedded password or an API key assignment leaves the credential in plaintext in those files. No existing target reached these directories. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at those paths. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Erlang shell log; the dedicated `--only erlang-history` test carries the mutation check, failing when the target wiring is broken. No local Erlang history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: SWI-Prolog history (`swipl-history`). Per SWI-Prolog's own `library(prolog_history)` source (verified 2026-12-15), SWI-Prolog stores its persistent commandline history in the `dir-history` directory below `user_app_config` — `~/.config/swi-prolog/dir-history/` on Linux, per the Reference Manual's `app_config` example — with one file per working directory whose name is the base32 encoding of the directory path, holding the queries as typed, so a query carrying a connection string with an embedded password or an API key assignment leaves the credential in plaintext in that file. No existing target reached this directory. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at those paths. Fixtures plant a dummy connection-string password and a dummy API key in a fixture SWI-Prolog history file; the dedicated `--only swipl-history` test carries the mutation check, failing when the target wiring is broken. No local SWI-Prolog history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: McFly history (`mcfly-history`). Per the McFly README (github.com/cantino/mcfly, Database Location, verified 2026-12-15), McFly stores its SQLite database in the OS-standard location — on Linux `~/.local/share/mcfly/history.db` (from `$XDG_DATA_DIR/mcfly/history.db`), with the legacy `~/.mcfly/history.db` used instead when `~/.mcfly/` exists — and records every executed command there with the command text stored as typed, alongside the shell's own history file, so a connection string with an embedded password or an API key assignment typed at the prompt leaves the credential in plaintext in that file. No existing target reached this path (bash-history / zsh-history / fish-history cover only the shells' own flat history files, and atuin-history covers Atuin's separate database). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such commands at those paths, including inside a SQLite-shaped blob. Fixtures plant a dummy connection-string password and a dummy API key in a fixture McFly history database; the (`history.db`, `database_connection_url`) and (`history.db`, `generic_assignment`) expected pairs already exist via the atuin-history fixture, so the mutation check for this target is carried by the dedicated `--only mcfly-history` test, which fails when the target wiring is broken. No local McFly database existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Atuin history (`atuin-history`). Per the Atuin documentation (docs.atuin.sh, Configuration, verified 2026-12-15), Atuin stores its data under `~/.local/share/atuin` and the shell history database defaults to `~/.local/share/atuin/history.db` (the `db_path` setting); every command the shell reports is recorded there as a row of the local SQLite database with the command text stored as typed, and the encryption Atuin applies covers the sync upload, not the local database, so a connection string with an embedded password or an API key assignment typed at the prompt leaves the credential in plaintext in that file. No existing target reached this path (bash-history / zsh-history / fish-history cover only the shells' own flat history files, which Atuin keeps alongside rather than replacing). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such commands at that path, including inside a SQLite-shaped blob. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Atuin history database; the mutation check confirms the (`history.db`, `database_connection_url`) and (`history.db`, `generic_assignment`) expected pairs and the `--only atuin-history` check fail when the target wiring is broken. No local Atuin database existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: PsySH history (`psysh-history`). Per the PsySH source (bobthecow/psysh, `src/Configuration.php`, `getHistoryFile`, and `src/ConfigPaths.php`, verified 2026-12-15 via gh), the history file defaults to `psysh_history` (or `psysh_history.jsonl` for the interactive readline, with an existing `history` file in the same directory also honoured) in the shell's current config directory, which is `~/.config/psysh` or `~/.psysh`, and older versions used `~/.psysh_history`; entered lines are stored verbatim, so a connection string with an embedded password or an API key assigned in a line typed in a PsySH session leaves the credential in plaintext in that file. No existing target reached any of these paths (php-history covers only `~/.php_history` from `php -a`). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such entries at that path. Fixtures plant a dummy connection-string password and a dummy API key in a fixture PsySH history; the mutation check confirms the (`psysh_history`, `database_connection_url`) and (`psysh_history`, `generic_assignment`) expected pairs and the `--only psysh-history` check fail when the target wiring is broken. No local PsySH history existed on kohaku-01, so the fixture layout is source-based.
- New scan target: Ammonite history (`ammonite-history`). Per the Ammonite source (com-lihaoyi/Ammonite, `amm/runtime/src/main/scala/ammonite/runtime/Storage.scala`, `Storage.Folder`, and `Defaults.ammoniteHome`, verified 2026-12-15 via gh), the Ammonite home defaults to `~/.ammonite` and the REPL persists its full history to the file named `history` directly under that home, written as a upickle JSON array of the entered lines, so a connection string with an embedded password or an API key assigned in a line typed in an Ammonite session leaves the credential in plaintext in that file. No existing target reached `~/.ammonite/history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such entries at that path, including in the JSON-array form Ammonite actually writes. Fixtures plant a dummy connection-string password and a dummy API key in a fixture Ammonite history; the mutation check confirms the (`history`, `database_connection_url`) and (`history`, `generic_assignment`) expected pairs and the `--only ammonite-history` check fail when the target wiring is broken. No local Ammonite history existed on kohaku-01, so the fixture layout is source-based.
- New scan target: LLDB history (`lldb-history`). Per the LLDB source (llvm/llvm-project, `lldb/source/Host/common/Editline.cpp`, `GetHistoryFilePath`, verified 2026-12-15 via gh), LLDB stores its command history in the user LLDB directory (`~/.lldb`) in a file named from the session prefix plus `-history` (`lldb-history` for the command-line LLDB), with entered lines stored verbatim, so a connection string with an embedded password or an API key assigned in an `expr` line typed in an LLDB session leaves the credential in plaintext in that file. No existing target reached `~/.lldb/lldb-history` (the existing gdb-history target reaches only `~/.gdb_history`). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at that path. Fixtures plant a dummy connection-string password and a dummy API key in a fixture lldb-history; the mutation check confirms the new (`lldb-history`, `database_connection_url`) and (`lldb-history`, `generic_assignment`) expected pairs and the `--only lldb-history` check fail when the target wiring is broken. No local lldb-history existed on kohaku-01, so the fixture layout is source-based.
- New scan target: GDB history (`gdb-history`). Per the GDB User Manual's Command History section (verified 2026-12-14), GDB reads its command history from, and with `set history save on` writes it back to, the history file named by the GDBHISTFILE environment variable, whose default in current GDB is `~/.gdb_history`, so commands typed in a GDB session are kept there in plaintext exactly as entered; a connection string with an embedded password or an API key assignment typed in a session (GDB sessions routinely run its embedded Python interpreter) therefore leaves the credential in plaintext in that file. No existing target reached `~/.gdb_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the default filename at the home directory is scanned; the GDBHISTFILE override is out of scope. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .gdb_history; the mutation check confirms the new (`.gdb_history`, `database_connection_url`) and (`.gdb_history`, `generic_assignment`) expected pairs and the `--only gdb-history` check fail when the target wiring is broken.
- New scan target: GNU Octave history (`octave-history`). Per the Octave quick reference card (verified 2026-12-14), the history command writes the session history to `~/.octave_hist` when no file argument is given, and Octave loads that file at startup, so commands typed at the Octave prompt are kept there in plaintext exactly as entered; a connection string with an embedded password or an API key assigned to a variable therefore leaves the credential in plaintext in that file. No existing target reached `~/.octave_hist`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default filename at the home directory is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .octave_hist; the mutation check confirms the new (`.octave_hist`, `database_connection_url`) and (`.octave_hist`, `generic_assignment`) expected pairs and the `--only octave-history` check fail when the target wiring is broken.
- New scan target: GHCi history (`ghci-history`). Per the GHC User's Guide's GHCi chapter (verified 2026-12-14), by default GHCi keeps its global command history in `~/.ghc/ghci_history`; newer GHC versions use `$XDG_DATA_HOME/ghc/ghci_history` (default `~/.local/share/ghc/ghci_history`) when `~/.ghc` does not exist, so a connection string with an embedded password or an API key bound to a variable typed at the GHCi prompt leaves the credential in plaintext in one of those files. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Fixtures plant a dummy connection-string password and a dummy API key in both fixture history files; the mutation check confirms the new (`ghci_history`, `database_connection_url`) and (`ghci_history`, `generic_assignment`) expected pairs and the `--only ghci-history` check fail when the target wiring is broken.
- New scan target: Groovy shell history (`groovysh-history`). Per the Groovy language documentation's groovysh chapter (verified 2026-12-14), groovysh stores its edit-line history as state under `~/.groovy`: `$HOME/.groovy/groovysh.history` in the classic shell and `$HOME/.groovy/groovysh_history` in the current JLine3-based shell, so a connection string with an embedded password or an API key assigned to a variable typed at the groovysh prompt leaves the credential in plaintext in one of those files. No existing target reached either location. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Fixtures plant a dummy connection-string password and a dummy API key in both fixture history files; the mutation check confirms the new (`groovysh.history`, `database_connection_url`), (`groovysh.history`, `generic_assignment`), (`groovysh_history`, `database_connection_url`) and (`groovysh_history`, `generic_assignment`) expected pairs and the `--only groovysh-history` check fail when the target wiring is broken.
- New scan target: PHP interactive shell history (`php-history`). Per the PHP manual's interactive shell page (verified 2026-12-14), the CLI SAPI's interactive shell (`php -a`, with readline) stores the user's history in `~/.php_history` (PHP 8.4.0+ can relocate it via `PHP_HISTFILE`), with inputs stored verbatim, so a connection string with an embedded password or an API key assigned to a variable typed at the PHP prompt leaves the credential in plaintext in that file. No existing target reached `~/.php_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default filename at the home directory is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .php_history; the mutation check confirms the new (`.php_history`, `database_connection_url`) and (`.php_history`, `generic_assignment`) expected pairs and the `--only php-history` check fail when the target wiring is broken.
- New scan target: R history (`r-history`). Per the R documentation for loadhistory/savehistory (verified 2026-12-14), on Unix-alikes the readline history mechanism is controlled by `R_HISTFILE`, whose default value is `.Rhistory`, and session commands are stored verbatim, so a connection string with an embedded password or an API key assigned to a variable typed at the R prompt leaves the credential in plaintext in that file. No existing target reached `~/.Rhistory`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Only the documented default filename at the home directory is scanned. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .Rhistory; the mutation check confirms the new (`.Rhistory`, `database_connection_url`) and (`.Rhistory`, `generic_assignment`) expected pairs and the `--only r-history` check fail when the target wiring is broken.
- New scan target: Julia REPL history (`julia-history`). Per the Julia REPL documentation (verified 2026-12-14), all executed commands in the Julia REPL are logged into `~/.julia/logs/repl_history.jl` along with a timestamp and the current REPL mode, so a connection string with an embedded password or an API key assigned to a variable typed at the REPL leaves the credential in plaintext in that file. No existing target reached `~/.julia/logs/repl_history.jl`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Fixtures plant a dummy connection-string password and a dummy API key in a fixture repl_history.jl (in the documented `# time:` / `# mode: julia` entry format); the mutation check confirms the new (`repl_history.jl`, `database_connection_url`) and (`repl_history.jl`, `generic_assignment`) expected pairs and the `--only julia-history` check fail when the target wiring is broken.
- New scan target: Ruby IRB history (`irb-history`). Per the Ruby IRB documentation (verified 2026-12-14), by default IRB stores up to 1000 input commands in `IRB.conf[:HISTORY_FILE]`, which defaults to `~/.irb_history`, so a connection string with an embedded password or an API key assigned to a constant typed at IRB leaves the credential in plaintext in that file. No existing target reached `~/.irb_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .irb_history; the mutation check confirms the new (`.irb_history`, `database_connection_url`) and (`.irb_history`, `generic_assignment`) expected pairs and the `--only irb-history` check fail when the target wiring is broken.
- New scan target: Deno REPL history (`deno-repl-history`). Per the Deno documentation (docs.deno.com, `runtime/reference/cli/repl` and `runtime/reference/env_variables`, verified 2026-12-15), the REPL stores its history by default in a file named `deno_history.txt` inside DENO_DIR, which defaults to `~/.cache/deno` on Linux, `~/Library/Caches/deno` on macOS and `%LOCALAPPDATA%/deno` on Windows (a `DENO_REPL_HISTORY` override is out of scope), so a connection string with an embedded password (`new URL('postgres://user:password@host/db')`) or an API key assigned to a variable typed at the Deno prompt leaves the credential in plaintext in that file. No existing target reached `deno_history.txt` at any of the three default locations. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at all three paths. Fixtures plant a dummy connection-string password and a dummy API key in fixture deno_history.txt files at all three locations; the mutation check confirms the new (`deno_history.txt`, `database_connection_url`) and (`deno_history.txt`, `generic_assignment`) expected pairs and the `--only deno-repl-history` check fail when the target wiring is broken. No local deno_history.txt existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Bun REPL history (`bun-repl-history`). Per the Bun REPL documentation (oven-sh/bun, `docs/runtime/repl.mdx`, verified 2026-12-15), the REPL automatically saves history to `~/.bun_repl_history` (up to 1000 entries) and loads it at the start of each session, with entered lines stored verbatim, so a connection string with an embedded password (`new URL('postgres://user:password@host/db')`) or an API key assigned to a variable typed at the Bun prompt leaves the credential in plaintext in that file. No existing target reached `~/.bun_repl_history` (the existing node-history target reaches only `~/.node_repl_history`). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at that path. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .bun_repl_history; the mutation check confirms the new (`.bun_repl_history`, `database_connection_url`) and (`.bun_repl_history`, `generic_assignment`) expected pairs and the `--only bun-repl-history` check fail when the target wiring is broken. No local .bun_repl_history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Node.js REPL history (`node-history`). Per the Node.js REPL documentation (verified 2026-12-14), by default the REPL persists history between sessions by saving inputs to a `.node_repl_history` file in the user's home directory, so a connection string with an embedded password or an API key assigned to a variable typed at the REPL leaves the credential in plaintext in that file. No existing target reached `~/.node_repl_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .node_repl_history; the mutation check confirms the new (`.node_repl_history`, `database_connection_url`) and (`.node_repl_history`, `generic_assignment`) expected pairs and the `--only node-history` check fail when the target wiring is broken.
- New scan target: bpython history (`bpython-history`). Per the bpython configuration documentation (the bpython-config(5) man page, verified 2026-12-15), the `hist_file` option defaults to `~/.pythonhist` and entered lines are stored there verbatim, so a connection string with an embedded password (`psycopg2.connect('postgres://user:password@host/db')`) or an API key assigned to a variable typed at the bpython prompt leaves the credential in plaintext in that file. No existing target reached `~/.pythonhist` (the python-history target reaches only `~/.python_history`). The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at that path. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .pythonhist; the mutation check confirms the new (`.pythonhist`, `database_connection_url`) and (`.pythonhist`, `generic_assignment`) expected pairs and the `--only bpython-history` check fail when the target wiring is broken. No local .pythonhist existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: ptpython history (`ptpython-history`). Per the ptpython source (prompt-toolkit/ptpython, `src/ptpython/entry_points/run_ptpython.py`, `get_config_and_history_file`, verified 2026-12-15), the history file defaults to a file named `history` inside the appdirs user data directory for ptpython (on Linux `~/.local/share/ptpython/history`); when the legacy `~/.ptpython/history` file exists it is used instead. Entered lines are stored verbatim, so a connection string with an embedded password (`psycopg2.connect('postgres://user:password@host/db')`) or an API key assigned to a variable typed at the ptpython prompt leaves the credential in plaintext in one of those files. No existing target reached either path. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines at those paths. Fixtures plant a dummy connection-string password and a dummy API key in both fixture history files; the (`history`, `generic_assignment`) expected pair already existed for other history targets, so the dedicated `--only ptpython-history` test carries the mutation check (renaming both files makes the scan empty). No local ptpython history existed on kohaku-01, so the fixture layout is source-based.
- New scan target: Python REPL history (`python-history`). Per the Python documentation for the site and readline modules (verified 2026-12-14), when Python is run in interactive mode the default readline configuration uses `~/.python_history` as the history save file and interactive lines are stored there verbatim, so a connection string with an embedded password (`psycopg2.connect('postgres://user:password@host/db')`) or an API key assigned to a variable typed at the REPL leaves the credential in plaintext in that file. No existing target reached `~/.python_history`. The scan reuses the existing `database_connection_url` and `generic_assignment` patterns; a pre-implementation probe confirmed those are the patterns that fire on such lines. Fixtures plant a dummy connection-string password and a dummy API key in a fixture .python_history; the mutation check confirms the new (`.python_history`, `database_connection_url`) and (`.python_history`, `generic_assignment`) expected pairs and the `--only python-history` check fail when the target wiring is broken. No local .python_history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Impala shell (`impala-shell`). Scan `~/.impalarc` for a literal LDAP password embedded in `ldap_password_cmd=echo ...`, with a path guard limited to `.impalarc`; external commands such as `cat` do not match.
- New scan target: DBeaver (`dbeaver`). Report non-empty workspace credential stores as potential exposures without decrypting them or showing their contents; counts represent files, not connections.
- DBeaver (`dbeaver`): also scan the sibling `data-sources.json` and report, per file, how many connections set `save-password: true` (the DBeaver data-sources.json reference, verified 2026-12-14, defines this boolean as storing the connection's credentials in the workspace credentials file). Only the count is reported — no connection names, hosts, user names or credential values — and nothing is decrypted. This completes the follow-up tracked in Issue #66.
- New scan target: kafkactl (`kafkactl`), reporting plaintext context SASL passwords, TLS key passphrases and registry passwords.
- New scan target: xh (`xh`). Scan `~/.config/xh/sessions/<host>/<name>.json` for persisted authorization headers, authentication values and cookies, reported masked.

- New scan target: Nix (`nix`), detecting masked `access-tokens` in `~/.config/nix/nix.conf`.
- New scan target: CloudMonkey (`cloudmonkey`), detecting non-empty profile API keys, secret keys, and passwords in its current and legacy config files.
- New scan target: OpenNebula CLI (`opennebula`). Scan `~/.one/one_auth` for its single-line plaintext username/password or username/token credential, reported masked; matching is restricted to that path.
- Scan Semgrep CLI and Guardian credential files for masked API and OAuth tokens (`--only semgrep`).
- New detection pattern: NATS NKey seeds (`nats_nkey_seed`). Per the NATS documentation (verified 2026-12-13), a credentials (.creds) file concatenates the user JWT with the private user NKey seed under a `BEGIN USER NKEY SEED` marker, and the seed alone can be used to sign and prove identity, so NKEYs are sensitive and should be treated as secrets. A seed is 58 characters: `S` plus a type letter (U user / A account / O operator / P cluster / C server) plus 56 base32 (A-Z2-7) characters; public NKeys are 56 characters and do not start with `S`, so they do not match. No pattern named this format before, so a seed pasted into an agent session transcript only surfaced behind a named assignment. Fixtures plant a dummy seed in the session transcript fixture; the mutation check confirms the new (`rollout-fixture.jsonl`, `nats_nkey_seed`) expected pair fails when the pattern is removed.

- New scan target: Remmina (`remmina`). Scan top-level `~/.local/share/remmina/*.remmina` connection files for non-empty stored passwords, which are weakly protected and reported masked without decryption.
- New scan target: Clash (`clash`). Scan `~/.config/clash/config.yaml` for plaintext proxy passwords, reported as `clash_proxy_password`.
- New scan target: MPD (`mpd`). Per the mpd.conf(5) manual (verified 2026-12-13), MPD searches for its configuration first at $XDG_CONFIG_HOME/mpd/mpd.conf (usually `~/.config/mpd/mpd.conf`), then at `~/.mpdconf`, then at `~/.mpd/mpd.conf`; the `password` parameter in those files holds an access password in cleartext in the form `password "PASS@read,add,control,admin"`. No existing target reached these files. A new `mpd_password` pattern is anchored on the quoted password@permissions line shape and guarded to those three paths only (the quoted line is also caught by `fetchmail_password` once the file is scanned, and the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture mpd.conf; the mutation check confirms the new (`mpd.conf`, `mpd_password`) expected pair and the `--only mpd` check fail when the target wiring is broken. No local mpd.conf existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: ncmpc (`ncmpc`). Per the ncmpc(1) manual page (verified 2026-12-13), ncmpc reads its user configuration file from `$XDG_CONFIG_HOME/ncmpc/config` (usually `~/.config/ncmpc/config`; older versions used `~/.ncmpc/config`), and the `password` option ("Use password when connecting") holds the MPD access password in cleartext in that file. No existing target reached either file. A new `ncmpc_password` pattern is anchored on the `password` assignment line shape and guarded to the `.config/ncmpc/config` and `.ncmpc/config` paths only. A pre-implementation probe confirmed the same line is also caught by `generic_assignment` once the file is scanned, so both pairs are recorded as expected in the dedicated test. Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`config`, `ncmpc_password`) expected pair and the `--only ncmpc` check fail when the target wiring is broken. No local ncmpc config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: ncmpcpp (`ncmpcpp`). Per the ncmpcpp(1) manual page (verified 2026-12-13), ncmpcpp reads its settings from `$XDG_CONFIG_HOME/ncmpcpp/config` and `$HOME/.ncmpcpp/config`, and the `mpd_password` option ("Use PASSWORD to authenticate to MPD") holds the MPD access password in cleartext in that file; values may be enclosed in quotation marks or not. No existing target reached either file. A new `ncmpcpp_mpd_password` pattern is anchored on the `mpd_password` assignment line shape and guarded to the `.config/ncmpcpp/config` and `.ncmpcpp/config` paths only (the line is also caught by `generic_assignment` once the file is scanned, verified by the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`config`, `ncmpcpp_mpd_password`) expected pair and the `--only ncmpcpp` check fail when the target wiring is broken. No local ncmpcpp config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: pianobar (`pianobar`). Per the pianobar(1) manual page (verified 2026-12-13), the per-user configuration file is `$XDG_CONFIG_HOME/pianobar/config` (usually `~/.config/pianobar/config`), and the `password` option is documented verbatim as "Your pandora.com password. Plain-text." (a `password_command` option can supply the password from a command instead; that line shape does not match the new pattern, and neither does `partner_password`). No existing target reached this file. A new `pianobar_password` pattern is anchored on the `password` assignment line shape and guarded to the `.config/pianobar/config` path only (the line is also caught by `generic_assignment` once the file is scanned, verified by the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`config`, `pianobar_password`) expected pair and the `--only pianobar` check fail when the target wiring is broken. No local pianobar config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: vdirsyncer (`vdirsyncer`). Per the vdirsyncer documentation (verified 2026-12-13), the configuration file is looked up at `~/.vdirsyncer/config` and `$XDG_CONFIG_HOME/vdirsyncer/config` (normally `~/.config/vdirsyncer/config`), and storage sections for CalDAV/CardDAV servers carry the account password in plain text as `password = "secret"` (the documentation offers `password.fetch` precisely because the plain form stores the password in cleartext). No existing target reached either file. A new `vdirsyncer_password` pattern is anchored on the `password` assignment with a double-quoted value (`password.fetch` / `password_command` lines do not match) and guarded to the two vdirsyncer config paths only. Fixtures plant a dummy password in a fixture XDG config; the mutation check confirms the new (`config`, `vdirsyncer_password`) expected pair and the `--only vdirsyncer` check fail when the target wiring is broken. No local vdirsyncer config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: curl (`curlrc`). Per the curl(1) man page (verified 2026-12-13), curl checks for a default config file at `$CURL_HOME/.curlrc`, `$XDG_CONFIG_HOME/curlrc` and `$HOME/.curlrc`, each line of that file is a command-line option, and the documented `-u` / `--user` option takes `<user:password>` for server authentication (likewise `--proxy-user` for a proxy). No existing target reached either file. A new `curlrc_password` pattern is anchored on the `user` / `proxy-user` option at line start, captures only the password segment after the colon, and is guarded to the `.curlrc` / `.config/curlrc` paths only. Fixtures plant a dummy password in a fixture `.curlrc`; the mutation check confirms the new (`.curlrc`, `curlrc_password`) expected pair and the `--only curlrc` check fail when the target wiring is broken. No local curlrc existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: taskwarrior (`taskwarrior`). Per the taskrc(5) man page (verified 2026-12-13), Taskwarrior obtains its configuration from `$HOME/.taskrc`, and the `taskd.credentials` setting is documented as `<organization>/<user>/<key>`, "User identification for the Taskserver, which includes a private key" (the task-sync(5) examples show the key as a UUID). No existing target reached that file. A new `taskd_credentials_key` pattern is anchored on the `taskd.credentials` assignment at line start, captures only the key segment, and is guarded to the `.taskrc` path only. Fixtures plant a dummy key in a fixture `.taskrc`; the mutation check confirms the new (`.taskrc`, `taskd_credentials_key`) expected pair and the `--only taskwarrior` check fail when the target wiring is broken. No local `.taskrc` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: poezio (`poezio`). Per the poezio(1) man page (verified 2026-12-13), the default configuration file is `~/.config/poezio/poezio.cfg`, and the shipped `default_config.cfg` carries the XMPP account password in plain text as a bare `password = <value>` line (the file itself notes the password is only asked at startup when this is left empty, and `eval_password` exists as the alternative). No existing target reached that file. A new `poezio_password` pattern is anchored on the bare `password` assignment at line start (the `eval_password` line does not match) and guarded to the poezio config path only. Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`poezio.cfg`, `poezio_password`) expected pair and the `--only poezio` check fail when the target wiring is broken. No local poezio config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: fdm (`fdm`). Per the fdm(1) manual page (verified 2026-12-13), the default per-user configuration file is `~/.fdm.conf`, and fdm.conf(5) defines POP3/IMAP accounts with a userpass element of the form `user "name" pass "secret"` (strings, passwords explicitly included, are double-quoted; fdm falls back to `~/.netrc` only when no pass is given, and that file has its own target). No existing target reached this file. A new `fdm_password` pattern is anchored on the `pass` keyword with a double-quoted value and guarded to the `.fdm.conf` path only (the same value is also caught by `fetchmail_password` once the file is scanned, verified by the fixture expected pairs and the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`.fdm.conf`, `fdm_password`) expected pair and the `--only fdm` check fail when the target wiring is broken. No local fdm config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Sublime Music (`sublime-music`). Per the sublime-music(1) manual page (verified 2026-12-13), the configuration file defaults to `~/.config/sublime-music/config.json`; the adapter ConfigurationStore source shows each secret is stored in that JSON as a two-element `[storage_type, value]` list, and with the `plaintext` storage type (used when no system keyring is available) the value is the server password itself, while the `keyring` type stores only a keyring entry id. No existing target reached this file. A new `sublime_music_plaintext_secret` pattern is anchored on the `[\"plaintext\", \"...\"]` list shape and guarded to the `.config/sublime-music/config.json` path only. Fixtures plant a dummy password in a fixture config.json; the mutation check confirms the new (`config.json`, `sublime_music_plaintext_secret`) expected pair and the `--only sublime-music` check fail when the target wiring is broken. No local sublime-music config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Mopidy (`mopidy`). Per the Mopidy configuration documentation and the Mopidy-Spotify extension documentation (verified 2026-12-13), a user-level Mopidy install reads `~/.config/mopidy/mopidy.conf`, whose extension sections (for example [spotify], [scrobbler] and [mpd]) hold account passwords in cleartext on `password` lines, alongside values such as the Spotify `client_secret`. No existing target reached this file. A new `mopidy_password` pattern is anchored on the bare `password` assignment line and guarded to the `.config/mopidy/mopidy.conf` path only (the line is also caught by `generic_assignment` once the file is scanned, and the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture mopidy.conf; the mutation check confirms the new (`mopidy.conf`, `mopidy_password`) expected pair and the `--only mopidy` check fail when the target wiring is broken. No local mopidy.conf existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: mongosh (`mongosh`). Per MongoDB's official mongosh documentation (verified 2026-12-13), the MongoDB Shell persists every typed command verbatim to `~/.mongodb/mongosh/mongosh_repl_history` on macOS and Linux, so connecting inside the shell with an embedded credential (`Mongo("mongodb://user:password@host")` / `connect("mongodb+srv://user:password@host")`) leaves the password in plaintext in that file. No existing target reached it. The embedded password is caught by the existing `database_connection_url` pattern; a pre-implementation probe confirmed that pattern is the only one that fires on such a line. The per-session `<LogID>_log` files are out of scope because mongosh redacts credentials in its logs. Fixtures plant a dummy connection string in a fixture mongosh_repl_history; the mutation check confirms the new (`mongosh_repl_history`, `database_connection_url`) expected pair and the `--only mongosh` check fail when the target wiring is broken. No local mongosh history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: psql (`psql`). Per PostgreSQL's official psql documentation (verified 2026-12-13), psql stores the history list in `~/.psql_history` by default on Unix (HISTFILE / PSQL_HISTORY can override it; `%APPDATA%\postgresql\psql_history` on Windows), and with the default HISTCONTROL=none every line read in interactive mode is saved verbatim, so a reconnect typed inside the session with an embedded credential (`\connect postgresql://user:password@host/db`) leaves the password in plaintext in that file. No existing target reached it. The embedded password is caught by the existing `database_connection_url` pattern; a pre-implementation probe confirmed that pattern is the only one that fires on such a line. Only the documented Unix default path is scanned. Fixtures plant a dummy connection string in a fixture .psql_history; the mutation check confirms the new (`.psql_history`, `database_connection_url`) expected pair and the `--only psql` check fail when the target wiring is broken. No local psql history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: redis-cli (`redis-cli`). Per the official Redis CLI documentation (verified 2026-12-13), the history of commands typed in interactive mode is preserved between restarts of the CLI in `~/.rediscli_history` (the `REDISCLI_HISTFILE` environment variable can override the filename), and commands are stored verbatim, so an `AUTH [username] password` command typed in the session leaves the server password in plain text in that file. No existing target reached it. A new `rediscli_auth_password` pattern is anchored on the `AUTH` command at line start, captures only the final (password) argument whether or not a username argument precedes it, and is guarded to the `.rediscli_history` path only; a pre-implementation probe confirmed no existing pattern fires on such a line under that path. Fixtures plant a dummy password in a fixture .rediscli_history; the mutation check confirms the new (`.rediscli_history`, `rediscli_auth_password`) expected pair and the `--only redis-cli` check fail when the target wiring is broken. No local redis-cli history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Bazaar (`bazaar`). Per the Bazaar documentation (Authentication Settings / Configuration Settings, verified 2026-12-13), configuration files are located in `$HOME/.bazaar` and `authentication.conf` describes credential information for remote servers: each section describes one authentication definition and may define a `password` entry, whose `password_encoding` defaults to plaintext when the field is absent. No existing target reached this file. A dedicated pattern `bazaar_password`, anchored on the documented `password=` assignment line shape and guarded to the `.bazaar/authentication.conf` path, captures the value; a pre-implementation probe confirmed that, with the existing path guards applied, the same line is also caught under that path by `generic_assignment`, `gftp_password` and `profanity_password`, and those co-captures are recorded honestly in the fixture expectations (four expected pairs in total). Fixtures plant a dummy password in a documented section; the mutation check confirms the four expected pairs and the `--only bazaar` check fail when the target wiring is broken. No local `authentication.conf` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: CVS (`cvs`). Per the CVS manual (Concurrent Versions System 1.11.23, section 2.9.3, verified 2026-12-13), after a successful `cvs login` the pserver password is permanently recorded, by default in `$HOME/.cvspass` (the `CVS_PASSFILE` environment variable can override the location; only the documented default path is scanned), one repository per line in the form `/1 :pserver:user@host:/path A<scrambled>` (the `/1` version prefix is absent in the older format). The manual states the passwords are not stored in cleartext but in a trivial encoding of the cleartext that "will not prevent even a naive attacker from gaining the password", so a leftover `.cvspass` is effectively a plaintext password store. No existing target reached this file. A dedicated pattern `cvs_password`, anchored on the documented line shape and guarded to the `.cvspass` path, captures the scrambled value without its `A` prefix; a pre-implementation probe confirmed that, with the existing path guards applied, no existing pattern fires on such a line under that path. Fixtures plant a dummy scrambled password in both line formats; the mutation check confirms the new (`.cvspass`, `cvs_password`) expected pair and the `--only cvs` check fail when the target wiring is broken. No local `.cvspass` existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: FlexGet (`flexget`). Per the FlexGet documentation (flexget.com / PyPI project page, verified 2026-12-13), FlexGet reads a YAML configuration file named `config.yml` from `~/.flexget` (the classic location) or `~/.config/flexget` (the XDG location), and download and site plugins take their service credentials directly in that file -- for example the transmission plugin's username / password pair, the deluge / rtorrent / qbittorrent plugin passwords, and the web_server web_ui password -- so service passwords are stored in plain text there. No existing target reached either file. The password values are caught by the existing `generic_assignment` pattern; a pre-implementation probe confirmed that, after the path guards of the dedicated patterns are applied, `generic_assignment` is the only pattern that fires on such a line under either config.yml path. Only the two documented default paths are scanned. Fixtures plant a dummy transmission password in fixture config.yml files at both paths; the mutation check confirms the new (`config.yml`, `generic_assignment`) expected pair and the `--only flexget` check fail when the target wiring is broken. No local FlexGet config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: DuckDB CLI (`duckdb`). Per DuckDB's official CLI documentation (verified 2026-12-13), the CLI reads and writes several files in the user's home directory, including `~/.duckdb_history`, which holds the command history. History lines are stored verbatim, so an ATTACH statement typed in the session with an embedded credential (`ATTACH 'postgres://user:password@host/db' AS pg (TYPE postgres);`) leaves the password in plaintext in that file. No existing target reached it. The embedded password is caught by the existing `database_connection_url` pattern; a pre-implementation probe confirmed that pattern is the only one that fires on such lines (it fired on both the postgres and mysql ATTACH lines in the probe). Fixtures plant a dummy connection string in a fixture .duckdb_history; the mutation check confirms the new (`.duckdb_history`, `database_connection_url`) expected pair and the `--only duckdb` check fail when the target wiring is broken. No local .duckdb_history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: MySQL client history (`mysql-history`). Per MySQL's official mysql client logging documentation (verified 2026-12-13), on Unix the mysql client writes statements executed interactively to a history file named `.mysql_history` in the user's home directory by default (MYSQL_HISTFILE can override it), and the documentation warns the file should be protected because sensitive information might be written to it, such as the text of SQL statements that contain passwords. A `CREATE USER` / `ALTER USER ... IDENTIFIED BY 'password'` statement therefore leaves the account password in plaintext in that file. No existing target reached it. A new `mysql_identified_by` pattern is anchored on the IDENTIFIED BY shape (including the `IDENTIFIED WITH <plugin> BY` form) and guarded to the `.mysql_history` path only; a pre-implementation probe confirmed no existing pattern fires on such lines. Fixtures plant a dummy IDENTIFIED BY password in a fixture .mysql_history; the mutation check confirms the new (`.mysql_history`, `mysql_identified_by`) expected pair and the `--only mysql-history` check fail when the target wiring is broken. No local .mysql_history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: SnowSQL (`snowsql`). Per Snowflake's official SnowSQL documentation (verified 2026-12-13), the SnowSQL configuration file is named `config`, lives by default in `~/.snowsql/` on Linux/macOS, and can define a connection password with the `password` option in the `[connections]` section, stored in plaintext. The existing `snowflake` target reads `~/.snowflake/connections.toml` and `~/.snowflake/config.toml` only, so no existing target reached `~/.snowsql/config`. A new `snowsql_password` pattern is anchored on the INI `password =` shape and guarded to the `.snowsql/config` path only; a pre-implementation probe confirmed the existing `generic_assignment` pattern also fires on such lines, so the mutation expectation is honestly recorded as two pairs. Fixtures plant a dummy password in a fixture .snowsql/config; the mutation check confirms the new (`config`, `snowsql_password`) expected pair and the `--only snowsql` check fail when the target wiring is broken. No local .snowsql existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: MariaDB client history (`mariadb-history`). Per the MariaDB client manual (mariadb(1), verified 2026-12-13), on Unix the mariadb client writes a record of executed statements to a history file named `.mariadb_history` in the user's home directory by default (MARIADB_HISTFILE can override it; `.mysql_history` is used only for backwards compatibility when `.mariadb_history` is missing), and the manual warns the file should be protected with a restrictive access mode because sensitive information might be written to it, such as the text of SQL statements that contain passwords. A `CREATE USER` / `ALTER USER ... IDENTIFIED BY 'password'` statement therefore leaves the account password in plaintext in that file. The existing `mysql-history` target reads `~/.mysql_history` only, so no existing target reached `~/.mariadb_history`. The scan reuses the `mysql_identified_by` pattern with its scan_bytes path guard extended to `.mariadb_history`; a pre-implementation probe confirmed no pattern fired on IDENTIFIED BY lines at that path before the change. Fixtures plant a dummy IDENTIFIED BY password in a fixture .mariadb_history; the mutation check confirms the new (`.mariadb_history`, `mysql_identified_by`) expected pair and the `--only mariadb-history` check fail when the target wiring is broken. No local .mariadb_history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Cassandra cqlsh history (`cqlsh-history`). Per the DataStax / Apache Cassandra cqlsh documentation (verified 2026-12-14), when a cqlsh session exits, the command history is appended to `~/.cassandra/cqlsh_history` by default, and the history is stored in plaintext as entered on the command line, including arguments that might contain sensitive values; the documentation explicitly warns that credentials passed on the command line can be stored in the `cqlsh_history` file. A `CREATE ROLE ... WITH PASSWORD = 'password' AND LOGIN = true` statement (or the legacy `CREATE USER ... WITH PASSWORD 'password'` form, both in the Apache Cassandra CREATE ROLE documentation, verified 2026-12-14) therefore leaves the account password in plaintext in that file. The existing `cassandra` target reads `~/.cassandra/cqlshrc` only, so no existing target reached `~/.cassandra/cqlsh_history`. A new `cqlsh_with_password` pattern is anchored on the WITH PASSWORD shape and guarded to the `.cassandra/cqlsh_history` path only; a pre-implementation probe confirmed the existing `generic_assignment` pattern also fires on the WITH PASSWORD = form, so the mutation expectation is honestly recorded as two pairs. Fixtures plant a dummy WITH PASSWORD password in a fixture cqlsh_history; the mutation check confirms the new (`cqlsh_history`, `cqlsh_with_password`) expected pair and the `--only cqlsh-history` check fail when the target wiring is broken. No local .cassandra directory existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Neo4j Cypher Shell history (`cypher-shell-history`). Per the Neo4j Operations Manual (verified 2026-12-14), cypher-shell saves its statement history by default to `<user home>/.neo4j/.cypher_shell_history` (older versions used `~/.cypher_shell_history`; both locations are scanned), and the Cypher Manual documents `CREATE USER name SET PASSWORD 'password'` and `ALTER USER name SET PASSWORD 'password'` with the password as a plaintext string literal, so a user-management statement typed in an interactive session leaves the account password in plaintext in that history file. No existing target reached either path. A new `cypher_shell_set_password` pattern is anchored on the CREATE/ALTER USER ... SET PASSWORD '...' shape and guarded to the two history paths only; a pre-implementation probe confirmed the same lines are also caught by the `fetchmail_password` pattern, so the mutation expectation is honestly recorded as two pairs. Fixtures plant a dummy SET PASSWORD literal in a fixture .neo4j/.cypher_shell_history; the mutation check confirms the new (`.cypher_shell_history`, `cypher_shell_set_password`) and (`.cypher_shell_history`, `fetchmail_password`) expected pairs and the `--only cypher-shell-history` check fail when the target wiring is broken. No local .neo4j directory or .cypher_shell_history file existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: SQLLine history (`sqlline-history`). Per the SQLLine manual (julianhyde.github.io/sqlline, verified 2026-12-14), the `!connect` command takes the JDBC URL of the database, followed by the username and password (followed optionally by the driver class name) — the manual's example is `!connect jdbc:oracle:thin:@localhost:1521:mydb scott tiger oracle.jdbc.driver.OracleDriver` — and the `historyFile` variable defaults to `$HOME/.sqlline/history` on UNIX, Linux and Mac OS (also stated in the Apache Drill shell documentation), so a connect typed in a session leaves the account password in plaintext in that file. No existing target reached `~/.sqlline/history`. A new `sqlline_connect_password` pattern is anchored on the `!connect jdbc:` shape and guarded to the `.sqlline/history` path only; a pre-implementation probe confirmed no existing pattern fires on such lines, so the mutation expectation is honestly recorded as one pair. Fixtures plant a dummy !connect password in a fixture .sqlline/history; the mutation check confirms the new (`history`, `sqlline_connect_password`) expected pair and the `--only sqlline-history` check fail when the target wiring is broken. No local .sqlline directory existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Apache Hive Beeline history (`beeline-history`). Per Apache Hive issue HIVE-13091 (verified 2026-12-14), the Beeline client logs the username and password from a connect command into the Beeline history file, usually found at `~/.beeline/history`. The Apache Hive HiveServer2 Clients documentation (verified 2026-12-14) shows the canonical command shape `!connect jdbc:hive2://host:port/db username password`, with the password as the third whitespace-separated argument after the JDBC URL (an optional driver class name may follow), so a connect typed in a session leaves the account password in plaintext in that file. No existing target reached `~/.beeline/history`. A new `beeline_connect_password` pattern is anchored on the `!connect jdbc:` shape and guarded to the `.beeline/history` path only; a pre-implementation probe confirmed no existing pattern fires on such lines, so the mutation expectation is honestly recorded as one pair. Fixtures plant a dummy !connect password in a fixture .beeline/history; the mutation check confirms the new (`history`, `beeline_connect_password`) expected pair and the `--only beeline-history` check fail when the target wiring is broken. No local .beeline directory existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: ClickHouse client history (`clickhouse-history`). Per the official ClickHouse client documentation (verified 2026-12-13), clickhouse-client keeps a history of entered commands and writes it to `.clickhouse-client-history` in the user's home directory by default. The history is verbatim, so a statement typed in a session such as `CREATE USER ... IDENTIFIED WITH sha256_password BY 'password'` (or the short form `IDENTIFIED BY 'password'`, both in the documented CREATE USER syntax) leaves the account password in plaintext in that file; with sha256_password the typed value is the plaintext password itself, which the server hashes. The existing `mysql-history` and `mariadb-history` targets read `~/.mysql_history` and `~/.mariadb_history` only, so no existing target reached `~/.clickhouse-client-history`. The scan reuses the `mysql_identified_by` pattern (whose regex already covers the `IDENTIFIED [WITH <method>] BY` shape) with its scan_bytes path guard extended to `.clickhouse-client-history`; a pre-implementation probe confirmed no pattern fired on IDENTIFIED BY lines at that path before the change. Fixtures plant a dummy IDENTIFIED BY password in a fixture .clickhouse-client-history; the mutation check confirms the new (`.clickhouse-client-history`, `mysql_identified_by`) expected pair and the `--only clickhouse-history` check fail when the target wiring is broken. No local .clickhouse-client-history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Vertica vsql history (`vsql-history`). Per the Vertica vsql Command Line Editing documentation (verified 2026-12-14), command history is automatically saved in `~/.vsql_history` when vsql exits and is reloaded when vsql starts (older Vertica documentation names the history file `~/.vsql_hist`; both locations are scanned), and the Vertica CREATE USER reference documents `CREATE USER name IDENTIFIED BY 'password'` with the password as a plaintext string literal (ALTER USER uses the same IDENTIFIED BY shape), so a user-management statement typed in an interactive session leaves the account password in plaintext in that history file. The existing `mysql-history` / `mariadb-history` / `clickhouse-history` targets read their own history files only, so no existing target reached either vsql history path. The scan reuses the `mysql_identified_by` pattern (whose regex already covers the `IDENTIFIED BY '...'` shape) with its scan_bytes path guard extended to `.vsql_history` and `.vsql_hist`; a pre-implementation probe confirmed no pattern fired on IDENTIFIED BY lines at those paths before the change. Fixtures plant a dummy IDENTIFIED BY password in a fixture .vsql_history; the mutation check confirms the new (`.vsql_history`, `mysql_identified_by`) expected pair and the `--only vsql-history` check fail when the target wiring is broken. No local .vsql_history or .vsql_hist existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: CockroachDB SQL shell history (`cockroach-history`). Per the CockroachDB source (pkg/cli/clisqlshell/sql.go, verified 2026-12-14 via gh code search), the SQL shell history file defaults to `~/.cockroachsql_history` (cmdHistFile = envutil.EnvOrDefaultString("COCKROACH_SQL_CLI_HISTORY", ".cockroachsql_history")), the cockroach sql documentation says command history becomes active in interactive terminal sessions, and the CockroachDB CREATE USER reference documents `CREATE USER name WITH PASSWORD 'password'` with the password as a plaintext string literal (ALTER USER uses the same WITH PASSWORD shape), so a user-management statement typed in an interactive session leaves the account password in plaintext in that history file. No existing target reached that path. The scan reuses the `cqlsh_with_password` pattern (whose regex already covers the `WITH PASSWORD '...'` shape) with its scan_bytes path guard extended to `.cockroachsql_history`; a pre-implementation probe confirmed the dedicated pattern was guarded away from that path before the change (only the `fetchmail_password` pattern, whose password-keyword shape also matches the line, fired there, so both pairs are recorded as expected). Fixtures plant a dummy WITH PASSWORD password in a fixture .cockroachsql_history; the mutation check confirms the new (`.cockroachsql_history`, `cqlsh_with_password`) and (`.cockroachsql_history`, `fetchmail_password`) expected pairs and the `--only cockroach-history` check fail when the target wiring is broken. No local .cockroachsql_history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: MySQL Shell history (`mysqlsh-history`). Per the MySQL Shell release notes / configuration documentation (verified 2026-12-14), the user configuration path defaults to `~/.mysqlsh/` on Unix and holds the Shell history file, the history is split by language into `history.sql` / `history.js` / `history.py` (older descriptions name a single `history` file), and entered statements persist there when history autosave is enabled; the MySQL CREATE USER reference documents `CREATE USER name IDENTIFIED BY 'password'` with the password as a plaintext string literal (ALTER USER uses the same IDENTIFIED BY shape), so a user-management statement typed in a SQL-mode session leaves the account password in plaintext in `history.sql`. The existing `mysql-history` target reads the classic mysql client's `~/.mysql_history` only, so no existing target reached either MySQL Shell history path. The scan reuses the `mysql_identified_by` pattern (whose regex already covers the `IDENTIFIED BY '...'` shape) with its scan_bytes path guard extended to `.mysqlsh/history.sql` and `.mysqlsh/history`; a pre-implementation probe confirmed no pattern fired on IDENTIFIED BY lines at those paths before the change. Fixtures plant a dummy IDENTIFIED BY password in a fixture .mysqlsh/history.sql; the mutation check confirms the new (`history.sql`, `mysql_identified_by`) expected pair and the `--only mysqlsh-history` check fail when the target wiring is broken. No local .mysqlsh existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: SnowSQL history (`snowsql-history`). Per the SnowSQL documentation (verified 2026-12-14), the interactive command line history file is named `history` and is located in `~/.snowsql/`, and Snowflake's official CREATE USER documentation documents `CREATE USER name PASSWORD = '<string>'` with the password enclosed in single or double quotes (ALTER USER ... SET PASSWORD = '<string>' uses the same shape), so a user-management statement typed in an interactive SnowSQL session leaves the account password in plaintext in that history file. The existing `snowsql` target reads `~/.snowsql/config` only, so no existing target reached `~/.snowsql/history`. A new `snowsql_user_password` pattern is anchored on the CREATE/ALTER USER ... PASSWORD = '...' shape and guarded to the `.snowsql/history` path only; a pre-implementation probe confirmed the existing `generic_assignment` pattern also fires on such lines, so the mutation expectation is honestly recorded as two pairs. Fixtures plant a dummy CREATE USER password in a fixture .snowsql/history; the mutation check confirms the new (`history`, `snowsql_user_password`) and (`history`, `generic_assignment`) expected pairs and the `--only snowsql-history` check fail when the target wiring is broken. No local .snowsql existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: InfluxDB 1.x CLI history (`influx-history`). Per the InfluxDB 1 documentation for the influx CLI (verified 2026-12-14), `influx` stores the last 1,000 commands in the user's home directory in `.influx_history`, and the InfluxDB authentication documentation documents `CREATE USER name WITH PASSWORD '<password>'` (with `WITH ALL PRIVILEGES` for admins) with the password as a single-quoted plaintext string, so a user-management statement typed in an interactive session leaves the account password in plaintext in that history file. The existing `influxdb` target reads `~/.influxdbv2/configs` only, so no existing target reached `~/.influx_history`. The scan reuses the `cqlsh_with_password` pattern (whose regex already covers the `WITH PASSWORD '...'` shape) with its scan_bytes path guard extended to `.influx_history`; a pre-implementation probe confirmed the dedicated pattern was guarded away from that path before the change (only the `fetchmail_password` pattern, whose password-keyword shape also matches the line, fired there, so both pairs are recorded as expected). Fixtures plant a dummy WITH PASSWORD password in a fixture .influx_history; the mutation check confirms the new (`.influx_history`, `cqlsh_with_password`) and (`.influx_history`, `fetchmail_password`) expected pairs and the `--only influx-history` check fail when the target wiring is broken. No local .influx_history existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Spotifyd (`spotifyd`). Per the spotifyd README / configuration documentation (verified 2026-12-13), the daemon reads `~/.config/spotifyd/spotifyd.conf`, whose `[global]` section holds the Spotify account password in cleartext on the `password` line (use_keyring / password_cmd are the documented alternatives). No existing target reached this file. A new `spotifyd_password` pattern is anchored on the bare `password` assignment line (so `password_cmd = ...` does not match; the line is also caught by `generic_assignment` once the file is scanned, and the dedicated pattern keeps the target explicitly identified) and guarded to the `.config/spotifyd/spotifyd.conf` path only. Fixtures plant a dummy password in a fixture spotifyd.conf; the mutation check confirms the new (`spotifyd.conf`, `spotifyd_password`) expected pair and the `--only spotifyd` check fail when the target wiring is broken. No local spotifyd.conf existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Kodi (`kodi`). Scan `~/.kodi/userdata/passwords.xml` for network source URL passwords using the path-guarded `kodi_source_password` pattern.
- New scan target: conda (`conda`). Scan `~/.condarc` for tokens in channel URL `/t/<token>/` paths and passwords in URL userinfo, reported as `condarc_channel_secret`.
- New scan target: HTTPie (`httpie`). Scan `~/.config/httpie/sessions/<host>/session.json` for persisted `Authorization` header values using the path-guarded `httpie_session_authorization` pattern. The `--only httpie` selector scans only HTTPie session files; fixtures cover masked findings, sessions without authorization, and path mutation.
- New scan target: pip (`pip`). Scan `~/.config/pip/pip.conf` and `~/.pip/pip.conf` for passwords embedded in package index URLs, using the path-guarded `pip_index_password` pattern.
- New scan target: toot (`toot`). Scan `~/.config/toot/config.json` for plaintext account access tokens using the path-guarded `toot_access_token` pattern. The `--only toot` selector limits scanning to this file.

- New scan target: cloudflared (`cloudflared`). Scan top-level `~/.cloudflared/*.json` tunnel credential files for plaintext `TunnelSecret` values, with masked output.
- New scan target: Sentinel Hub (`sentinelhub`). Per the sentinelhub-py configuration documentation (verified 2026-12-12), the client reads `~/.config/sentinelhub/config.toml`, whose profile sections hold the `sh_client_secret` OAuth client secret in cleartext. No existing target reached this file. A new `sentinelhub_client_secret` pattern is anchored on the `sh_client_secret` TOML line (that line is also caught by `generic_assignment` once the file is scanned; the dedicated pattern keeps the target explicitly identified) and guarded to the `.config/sentinelhub/config.toml` path only. Fixtures plant a dummy secret in a fixture config.toml; the mutation check confirms the new (`config.toml`, `sentinelhub_client_secret`) expected pair and the `--only sentinelhub` check fail when the target wiring is broken. No local config.toml existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: ECMWF Web API (`ecmwfapi`). Per the ECMWF Web API documentation (ECMWF Confluence "Install ECMWF API Key" / public datasets pages and the ecmwf-api-client package readme, verified 2026-12-12), users copy the JSON object from https://api.ecmwf.int/v1/key/ into `~/.ecmwfapirc`, whose `"key"` field holds the API access key in cleartext. No existing target reached this file. The bare word `key` is not a secret-bearing name for `generic_assignment`, so a new `ecmwfapi_key` pattern is anchored on the JSON `"key"` line and guarded to the `.ecmwfapirc` path only. Fixtures plant a dummy key in a fixture .ecmwfapirc; the mutation check confirms the new (`.ecmwfapirc`, `ecmwfapi_key`) expected pair and the `--only ecmwfapi` check fail when the target wiring is broken. No local .ecmwfapirc existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: bip (`bip`). Per the bip.conf(5) man page (verified 2026-12-13), bip's configuration file is `~/.bip/bip.conf` (bipdir defaults to `$HOME/.bip`), and the connection sub-section's `password` option is the IRC server password sent upon connection, stored as a quoted string terminated with a semicolon; the `sasl_password` option holds the connection's SASL password in the same shape. No existing target reached this file. A new `bip_password` pattern is anchored on the quoted password assignment shape and guarded to the `.bip/bip.conf` path only. A pre-implementation probe confirmed the same line is also caught by the `irssi_password` and `generic_assignment` patterns once the file is scanned, so all three (`bip.conf`, ...) pairs are recorded as expected. Fixtures plant a dummy password in a fixture bip.conf; the mutation check confirms the new expected pairs and the `--only bip` check fail when the target wiring is broken. No local .bip/bip.conf existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Pan (`pan`). Per the pan(1) man page (verified 2026-12-13), Pan's user data directory PAN_HOME defaults to `$HOME/.pan2`, and Pan stores each news server in `.pan2/servers.xml`, whose `<password>` element holds the server password in cleartext when the desktop keyring is not used (with keyring storage the element instead holds the placeholder HANDLED_BY_GNOME_KEYRING). No existing target reached this file. A new `pan_password` pattern is anchored on the `<password>` element shape and guarded to the `.pan2/servers.xml` path only. A pre-implementation probe confirmed the same line is also caught by the `maven_settings_password`, `clickhouse_password` and `pidgin_password` patterns once the file is scanned, so all four (`servers.xml`, ...) pairs are recorded as expected. Fixtures plant a dummy password in a fixture servers.xml; the mutation check confirms the new expected pairs and the `--only pan` check fail when the target wiring is broken. No local .pan2/servers.xml existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: tin (`tin`). Per the tin documentation (tin(1) / tin(5) and the tin AUTHINFO authentication note, verified 2026-12-13), tin reads `~/.newsauth` in the home directory, whose lines have the shape `nntpserver password [user]`, so the NNTP server password sits in cleartext as the second field of the line (tin warns when the file permissions are not 0600 but still uses it). No existing target reached this file. A new `tin_password` pattern is anchored on that line shape and guarded to the `.newsauth` path only. A pre-implementation probe confirmed no existing pattern catches this line once the file is scanned, so the single (`.newsauth`, `tin_password`) pair is recorded as expected. Fixtures plant a dummy password in a fixture .newsauth; the mutation check confirms the new expected pair and the `--only tin` check fail when the target wiring is broken. No local .newsauth existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: sylpheed (`sylpheed`). Per the Sylpheed FAQ (verified 2026-12-13), Sylpheed creates its configuration files under `$HOME/.sylpheed-2.0/` and `accountrc` holds the settings for POP/IMAP/NNTP accounts (the legacy `~/.sylpheed/accountrc` location is named by the sylpheed-claws(1) manual page), and the password is stored in plaintext in the Sylpheed configuration file under the accountrc key `password`. No existing target reached either file. A new `sylpheed_password` pattern is anchored on the `password` assignment line shape and guarded to the `.sylpheed-2.0/accountrc` and `.sylpheed/accountrc` paths only. A pre-implementation probe confirmed the same line is also caught by `generic_assignment`, `gftp_password` and `profanity_password` once the file is scanned, so all four pairs are recorded as expected in the dedicated test. Fixtures plant a dummy password in a fixture accountrc; the mutation check confirms the new (`accountrc`, `sylpheed_password`) expected pair and the `--only sylpheed` check fail when the target wiring is broken. No local Sylpheed config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: slrn (`slrn`). Per the slrn reference manual (verified 2026-12-13), slrn's personal configuration file is `~/.slrnrc` in the home directory, and the `nnrpaccess host username password` command holds the NNTP server password in cleartext (the manual warns that the password is left written on disk unless it is set to an empty string so slrn prompts for it on startup). No existing target reached this file. A new `slrn_password` pattern is anchored on the `nnrpaccess` command line shape and guarded to the `.slrnrc` path only (an empty quoted password cannot match: the capture requires at least eight password characters). A pre-implementation probe confirmed no existing pattern catches this line once the file is scanned, so the single (`.slrnrc`, `slrn_password`) pair is recorded as expected. Fixtures plant a dummy password in a fixture .slrnrc; the mutation check confirms the new expected pair and the `--only slrn` check fail when the target wiring is broken. No local .slrnrc existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: senpai (`senpai`). Per the senpai documentation (senpai(1) / senpai(5), verified 2026-12-13), senpai reads an scfg config file at `$XDG_CONFIG_HOME/senpai/senpai.scfg` (`~/.config/senpai/senpai.scfg` when XDG_CONFIG_HOME is unset), and the `password` directive holds the SASL authentication password directly in plaintext (`password-cmd` is documented as the alternative to providing the password directly in plaintext). No existing target reached this file. A new `senpai_password` pattern is anchored on the `password` directive line shape and guarded to the `.config/senpai/senpai.scfg` path only (the `password-cmd` line cannot match it: a hyphen, not whitespace, follows the word `password`). The same line is also caught by the `msmtp_password`, `mpop_password`, `fetchmail_password` and `sitecopy_password` patterns once the file is scanned, verified by a pre-implementation probe and the mutation check, so all five pairs are recorded as expected. Fixtures plant a dummy password in a fixture config; the mutation check confirms the five (`senpai.scfg`, ...) expected pairs and the `--only senpai` check fail when the target wiring is broken. No local senpai config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: meli (`meli`). Per the meli documentation (meli.conf(5), verified 2026-12-13), meli reads a plain-text TOML config file at `$XDG_CONFIG_HOME/meli/config.toml` (`~/.config/meli/config.toml` when XDG_CONFIG_HOME is unset), and an IMAP/JMAP account's `server_password` option holds the server password directly in the file (`server_password_command` is the documented alternative). No existing target reached this file. A new `meli_server_password` pattern is anchored on the `server_password` option line shape and guarded to the `.config/meli/config.toml` path only (the same line is also caught by `generic_assignment` once the file is scanned, verified by a pre-implementation probe and the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`config.toml`, `meli_server_password`) and (`config.toml`, `generic_assignment`) expected pairs and the `--only meli` check fail when the target wiring is broken. No local meli config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: usql (`usql`). Per the usql documentation (github.com/xo/usql README, Configuration / connections section, verified 2026-12-13), usql reads a YAML config file at `~/.config/usql/config.yaml` on Linux (when XDG_CONFIG_HOME is unset), and named connections under `connections:` can be a DSN string such as `postgres://user:password@host/db` (or a map with a `url:` DSN, or a plain `password:` field), holding the password in cleartext in the URL userinfo. No existing target reached this file. A new `usql_dsn_password` pattern is anchored on the connection-entry DSN line shape and guarded to the `.config/usql/config.yaml` path only (the same line is also caught by `database_connection_url` once the file is scanned, verified by the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`config.yaml`, `usql_dsn_password`) and (`config.yaml`, `database_connection_url`) expected pairs and the `--only usql` check fail when the target wiring is broken. No local usql config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: sq (`sq`). Per the sq documentation (sq.io/docs/source and sq.io/docs/config, verified 2026-12-13), sq stores its main config in a `sq.yml` file in its config dir (`~/.config/sq` on Linux), and a source's `location` can be a database connection string such as `postgres://user:password@host/db`, holding the password in cleartext in the URL userinfo (secret placeholders such as `${keyring:...}` are an opt-in alternative, not the default). No existing target reached this file. A new `sq_dsn_password` pattern is anchored on the `location:` DSN line shape and guarded to the `.config/sq/sq.yml` path only (the same line is also caught by `database_connection_url` once the file is scanned, verified by the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`sq.yml`, `sq_dsn_password`) and (`sq.yml`, `database_connection_url`) expected pairs and the `--only sq` check fail when the target wiring is broken. No local sq config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Harlequin (`harlequin`). Per the Harlequin documentation (harlequin.sh, verified 2026-12-13), Harlequin searches the home directory for a file called `.harlequin.toml`, and its `[profiles.*]` sections can specify adapter options including the host, username, and password for a database connection, holding the password in cleartext in a TOML assignment. No existing target reached this file. A new `harlequin_password` pattern is anchored on the bare `password` assignment line and guarded to the `.harlequin.toml` path only (the same line is also caught by `generic_assignment` once the file is scanned, verified by the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`.harlequin.toml`, `harlequin_password`) and (`.harlequin.toml`, `generic_assignment`) expected pairs and the `--only harlequin` check fail when the target wiring is broken. No local Harlequin config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: pgcli (`pgcli`). Per the pgcli configuration documentation (pgcli.com/config, verified 2026-12-13), user settings live in `~/.config/pgcli/config` (created on first launch), and server connections can be stored as DSN aliases in its `[alias_dsn]` section in the form `postgresql://user:password@host:port/db`, holding the database password in cleartext in the URL userinfo. No existing target reached this file. A new `pgcli_dsn_password` pattern is anchored on that DSN line shape and guarded to the `.config/pgcli/config` path only (the same line is also caught by `database_connection_url` once the file is scanned, verified by the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`config`, `pgcli_dsn_password`) and (`config`, `database_connection_url`) expected pairs and the `--only pgcli` check fail when the target wiring is broken. No local pgcli config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: mycli (`mycli`). Per the mycli documentation (mycli.net configuration / connection pages, verified 2026-12-13), user settings live in `~/.myclirc` (the XDG layout `~/.config/mycli/myclirc` is also read), and server connections can be stored as DSN aliases in its `[alias_dsn]` section in the form `mysql://user:password@host:port/db`, holding the database password in cleartext in the URL userinfo. No existing target reached these files. A new `mycli_dsn_password` pattern is anchored on that DSN line shape and guarded to the `.myclirc` and `.config/mycli/myclirc` paths only (the same line is also caught by `database_connection_url` once the file is scanned, verified by the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture .myclirc; the mutation check confirms the new (`.myclirc`, `mycli_dsn_password`) and (`.myclirc`, `database_connection_url`) expected pairs and the `--only mycli` check fail when the target wiring is broken. No local myclirc existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: yt-dlp (`yt-dlp`). Per the yt-dlp README CONFIGURATION section (verified 2026-12-13), the per-user configuration files are $XDG_CONFIG_HOME/yt-dlp/config (recommended on Linux/macOS), $XDG_CONFIG_HOME/yt-dlp.conf, ~/yt-dlp.conf and ~/yt-dlp.conf.txt, and any command-line option may be placed in them, one option per line; the Authentication Options include -p/--password (account password), --video-password (video password) and --ap-password (Adobe Pass password). No existing target reached these files. A new `ytdlp_password` pattern is anchored on those option line shapes (space or `=` separator) and guarded to the four documented per-user configuration paths only (the same line is also caught by `fetchmail_password` once the file is scanned, verified by the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture config; the mutation check confirms the new (`config`, `ytdlp_password`) and (`config`, `fetchmail_password`) expected pairs and the `--only yt-dlp` check fail when the target wiring is broken. No local yt-dlp configuration existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: cmus (`cmus`). Per the cmus(1) manual page (verified 2026-12-13), cmus reads $XDG_CONFIG_HOME/cmus/autosave (the file it automatically creates and overwrites on exit) and then $XDG_CONFIG_HOME/cmus/rc (the static per-user configuration file); both hold options as `set <option>=<value>` command lines, and the passwd option is documented as the password for TCP/IP connections, required if listening on host[:port]. No existing target reached these files. A new `cmus_passwd` pattern is anchored on the `set passwd=` line shape and guarded to the `.config/cmus/rc` and `.config/cmus/autosave` paths only (the same line is also caught by `generic_assignment` once the file is scanned, verified by the mutation check; the dedicated pattern keeps the target explicitly identified). Fixtures plant a dummy password in a fixture rc; the mutation check confirms the new (`rc`, `cmus_passwd`) and (`rc`, `generic_assignment`) expected pairs and the `--only cmus` check fail when the target wiring is broken. No local cmus configuration existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: twurl (`twurl`). Per the twurl README (verified 2026-12-13), twurl stores the access token information from the first authorization in `~/.twurlrc`, whose YAML profiles hold `consumer_secret`, access `token` and token `secret` values in cleartext for each authorized account. No existing target reached this file. A new `twurl_credential` pattern is anchored on those YAML credential lines and guarded to the `.twurlrc` path only (the same lines are also caught by `generic_assignment` once the file is scanned; the dedicated pattern keeps the target explicitly identified). Fixtures plant dummy credentials in a fixture .twurlrc; the mutation check confirms the new (`.twurlrc`, `twurl_credential`) and (`.twurlrc`, `generic_assignment`) expected pairs and the `--only twurl` check fail when the target wiring is broken. No local .twurlrc existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Copernicus CDS API (`cdsapi`). Per the CDS API setup documentation (Copernicus Atmosphere / Climate Data Store "How to use the CDS API" pages and the cdsapi package readme, verified 2026-12-12), the cdsapi client reads its credentials from `~/.cdsapirc`, whose `key:` line holds the personal access token (legacy form `<UID>:<API key>`) in cleartext. No existing target reached this file. The bare word `key` is not a secret-bearing name for `generic_assignment`, so a new `cdsapi_key` pattern is anchored on the `key:` line and guarded to the `.cdsapirc` path only. Fixtures plant a dummy key in a fixture .cdsapirc; the mutation check confirms the new (`.cdsapirc`, `cdsapi_key`) expected pair and the `--only cdsapi` check fail when the target wiring is broken. No local .cdsapirc existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: mailrc (`mailrc`). Scan `~/.mailrc` for plaintext SMTP authentication passwords and passwords in machine entries, using the `mailrc_password` pattern. The `--only mailrc` selector limits scanning to this file.
- New scan target: Akamai EdgeGrid (akamai). Akamai CLI tools read their per-user credentials from the INI-style `~/.edgerc` file, whose `client_secret`, `access_token` and `client_token` values are stored in plaintext. The new `akamai_edgerc_secret` pattern is anchored to those line-start assignments; fixtures verify all three values are detected while comment and nested-text lookalikes are ignored. The expected (`.edgerc`, `akamai_edgerc_secret`) pair and the `--only akamai` check also ensure a broken target path is caught.

- New scan target: Legendary (legendary). Scan `~/.config/legendary/user.json` for plaintext OAuth access and refresh tokens.

- New scan target: Bitcoin Core (`bitcoin`). Scan `~/.bitcoin/bitcoin.conf` for plaintext `rpcpassword` values; hashed `rpcauth` entries are out of scope.

- New scan target: borgmatic (`borgmatic`). Scan the current `~/.config/borgmatic/config.yaml` and legacy `~/.config/borgmatic.d/config.yaml` for plaintext `encryption_passphrase` values, reported under the `borgmatic_passphrase` pattern.

- New scan target: OBS Studio (obsstudio). Scan each profile's `service.json` under the Linux and macOS configuration roots for plaintext stream keys, with masked output.

- New scan target: Signal Desktop (signal). Signal Desktop stores its local configuration at `~/.config/Signal/config.json` on Linux and `~/Library/Application Support/Signal/config.json` on macOS; the JSON `key` field is the SQLCipher key for the local message store, stored as plaintext hexadecimal. A dedicated `signal_db_key` pattern is anchored to a full JSON `key` line containing exactly 64 hexadecimal characters. Fixtures cover both platform paths with dummy keys; the path-mutation check confirms that breaking those candidates removes only the Signal expected pair and `--only signal` findings.

- New scan target: Himalaya (himalaya). Scan `~/.config/himalaya/config.toml` for raw plaintext account passwords in `passwd.raw` values; the dedicated line-anchored `himalaya_passwd` pattern does not match `passwd.cmd` command references. The fixture includes a dummy raw password plus command, comment, and embedded-text controls; mutation validation confirms that breaking the candidate path fails only the expected finding and `--only himalaya` checks.

- New scan target: NeoMutt (neomutt). Scan `~/.config/neomutt/neomuttrc` and the legacy `~/.neomuttrc`, where `imap_pass`, `pop_pass` and `smtp_pass` can contain plaintext account passwords. A dedicated `neomutt_pass` pattern captures quoted literal assignments while excluding shell-variable and command-substitution values. Fixtures cover both paths; breaking the XDG candidate path makes exactly the expected-pair and `--only neomutt` checks fail.
- New scan target: authinfo (`authinfo`). Scan `~/.authinfo` for plaintext passwords in `machine` entries using the new `authinfo_password` pattern; encrypted `~/.authinfo.gpg` is out of scope. Fixtures cover masked output, the selector, and a broken candidate path.
- New scan target: netrc (`netrc`). Scan `~/.netrc` for masked plaintext passwords in classic `machine` and `default` entries.
- New scan target: aerc (aerc). Scans `~/.config/aerc/accounts.conf` for plaintext passwords embedded in URLs on `source`, `outgoing` and `source-cred` lines. The dedicated `aerc_url_password` pattern is line-anchored, so unrelated URL settings are ignored. Fixtures cover all three settings and an unrelated URL; tests verify the expected finding and `--only aerc` selector.

- New scan target: Quassel (quassel). Per Quassel bug #1448 (verified 2026-12-12), the Quassel client stores its configuration in `~/.config/quassel-irc.org/quasselclient.conf` in plain ASCII, with each core account password in plain text as a numbered `N\Password=...` line under `[CoreAccounts]`; bug #1505 (Debian #806500) shows the same file under the older `~/.config/quasselirc.org/` spelling. No existing target reached either file. A new `quassel_password` pattern is anchored on the numbered backslash prefix, which distinguishes this shape from other `Password=` assignments. Fixtures plant a dummy password in a fixture quasselclient.conf; the mutation check confirms the new (`quasselclient.conf`, `quassel_password`) expected pair and the `--only quassel` check fail when the target wiring is broken. No local Quassel configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: NcFTP (ncftp). NcFTP stores bookmark data in `$HOME/.ncftp/bookmarks`, and with the `save-passwords` variable set to yes it saves passwords along with the bookmarks; the ncftp(1) man page (verified 2026-12-12) notes the passwords are not in clear text but are trivial to decode, and NcFTP's bookmark.c writes each bookmark as one comma-separated line (bookmark name, host, user, password, account, directory, ...) with the password field base64-encoded via ToBase64. No existing target reached that file. A new `ncftp_password` pattern is anchored on the fourth comma-separated field in that file shape. Fixtures plant a dummy base64-shaped password in a fixture bookmarks file; the mutation check confirms the new (`bookmarks`, `ncftp_password`) expected pair and the `--only ncftp` check fail when the target wiring is broken. No local NcFTP configuration existed on kohaku-01, so the fixture layout is documentation/source-based.

- New scan target: gFTP (gftp). gFTP stores bookmarks in `$HOME/.gftp/bookmarks` (per gFTP's own README, verified 2026-12-12; newer builds may also use `~/.config/gftp/bookmarks`), and the gFTP Users Guide shows bookmark passwords written into that file as `password=` lines in plain text unless the scrambled option is enabled, whose algorithm gFTP's own source header calls not secure. No existing target reached that file. A new `gftp_password` pattern is anchored on the `password=` key at line start in that file shape. Fixtures plant a dummy password in a fixture bookmarks file; the mutation check confirms the new (`bookmarks`, `gftp_password`) expected pair and the `--only gftp` check fail when the target wiring is broken. No local gFTP configuration existed on kohaku-01, so the fixture layout is documentation/source-based.

- New scan target: aria2 (aria2). aria2 reads its configuration file from the legacy path `$HOME/.aria2/aria2.conf` when present, otherwise from `$XDG_CONFIG_HOME/aria2/aria2.conf` (usually `~/.config/aria2/aria2.conf`), per the FILES section of the aria2 manual (aria2c(1), verified 2026-12-12). The file holds one NAME=VALUE option per line, and the manual warns that confidential information such as user/password might be included in the configuration file and recommends changing its mode bits (e.g. chmod 600); options such as `rpc-secret` (the JSON-RPC token) and `http-proxy-passwd` hold credentials in plain text. No existing target reached either file. The stored values are caught by the existing `generic_assignment` pattern on the secret / passwd assignments. Fixtures plant a dummy credential in fixture copies of both config locations; the mutation check confirms the new (`aria2.conf`, `generic_assignment`) expected pair and the `--only aria2` check fail when the target wiring is broken. No local aria2 configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: qBittorrent (qbittorrent). qBittorrent keeps its settings in `qBittorrent.conf`, which on Linux lives in the per-user config folder `~/.config/qBittorrent` (the Gentoo wiki, verified 2026-12-12, lists `~/.config/qBittorrent/qBittorrent.conf` as the main configuration file for a user and shows the [Preferences] `WebUI\Password_PBKDF2` line as the WebUI password line to comment out when resetting the login; reset guides verified the same day show the value is a PBKDF2-HMAC-SHA512 hash in `@ByteArray(...)` form, base64 salt and hash separated by a colon). A salted password hash is an offline-crackable leftover credential. The per-user copies `~/.config/qBittorrent/qBittorrent.conf` and `~/.config/qbittorrent/qBittorrent.conf` are scanned; no existing target reached these files. A new `qbittorrent_password_hash` pattern is anchored on the `WebUI\Password_PBKDF2` key shape and captures the salt:hash payload. Fixtures plant a dummy hash in a fixture .config/qBittorrent/qBittorrent.conf; the mutation check confirms the new (`qBittorrent.conf`, `qbittorrent_password_hash`) expected pair and the `--only qbittorrent` check fail when the target wiring is broken. No local qBittorrent configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Transmission (transmission). Transmission keeps its settings in `settings.json`, which for a per-user install lives in `~/.config/transmission` or `~/.config/transmission-daemon` (guides verified 2026-12-12, including the Rocky Linux transmission-daemon docs, show `.config/transmission-daemon/settings.json` as the daemon configuration file and the `"rpc-password"` entry as the RPC / web-interface password entry: the plain text password is entered there and Transmission replaces it on the next restart with a salted hash in `{...}` form). A salted hash is an offline-crackable leftover credential, and a not-yet-restarted file still holds the plain text. The per-user copies `~/.config/transmission/settings.json` and `~/.config/transmission-daemon/settings.json` are scanned; no existing target reached these files. A new `transmission_rpc_password` pattern is anchored on the `"rpc-password"` key shape and captures the stored value. Fixtures plant a dummy salted hash in a fixture .config/transmission/settings.json; the mutation check confirms the new (`settings.json`, `transmission_rpc_password`) expected pair and the `--only transmission` check fail when the target wiring is broken. No local Transmission configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Jackett (jackett). Jackett keeps its server settings in `ServerConfig.json` inside its per-user config folder, which on Linux is `~/.config/Jackett` (verified 2026-12-12: install guides read values back with `grep -i '"Port"' ~/.config/Jackett/ServerConfig.json` and state the API key is stored as `APIKey` in that file). The file holds the instance API key in plain text; that key is what every Torznab consumer (Sonarr, Radarr and similar apps) sends with each request, so it grants full use of the Jackett instance and its configured indexers. The per-user copies `~/.config/Jackett/ServerConfig.json` and `~/.config/jackett/ServerConfig.json` are scanned; no existing target reached these files. The stored key is caught by the existing `generic_assignment` pattern on the `APIKey` assignment. Fixtures plant a dummy key in a fixture .config/Jackett/ServerConfig.json; the mutation check confirms the new (`ServerConfig.json`, `generic_assignment`) expected pair and the `--only jackett` check fail when the target wiring is broken. No local Jackett configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Syncthing (syncthing). Syncthing keeps its configuration in `config.xml`; the syncthing-config man page (verified 2026-12-12) states the configuration directory defaults to `$HOME/.config/syncthing` on Unix-like systems (changed in version 1.27.0 to `$HOME/.local/state/syncthing`) and defines the `<gui>` element's `<apikey>` as "the API key that enables usage of the REST interface". The key grants full control of the Syncthing instance through the REST API and is stored in plain text. The per-user copies `~/.config/syncthing/config.xml`, `~/.config/Syncthing/config.xml` and `~/.local/state/syncthing/config.xml` are scanned; no existing target reached these files (the sonarr target scans different config.xml paths and a capitalised `<ApiKey>` element). A new `syncthing_api_key` pattern is anchored on the lowercase `<apikey>` element shape and captures the 32-character alphanumeric key. Fixtures plant a dummy key in a fixture .config/syncthing/config.xml; the mutation check confirms the new (`config.xml`, `syncthing_api_key`) expected pair and the `--only syncthing` check fail when the target wiring is broken. No local Syncthing configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Readarr (readarr). Readarr (a Servarr app, the ebook and audiobook counterpart of Sonarr; retired by the Servarr team, with existing installs still in the field) keeps its host settings in `config.xml`, which on Linux lives in the per-user appdata folder `~/.config/Readarr` (verified 2026-12-12: QuickBox docs read the port back from `~/.config/Readarr/config.xml` with `grep -E '<Port>'`, place the database at `~/.config/Readarr/readarr.db` in the same folder, and note updates auto-detect the channel from config.xml). The key grants full admin access to the instance and is stored in plain text. The per-user copies `~/.config/Readarr/config.xml` and `~/.config/readarr/config.xml` are scanned; no existing target reached these files. A new `readarr_api_key` pattern is anchored on the `<ApiKey>` element shape and captures the 32-hexadecimal-character key (the element shape is shared with Sonarr/Radarr/Lidarr/Prowlarr, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/Readarr/config.xml; the mutation check confirms the `--only readarr` check fails when the target wiring is broken (the expected pair (config.xml, readarr_api_key) is also satisfiable by the Sonarr/Radarr/Lidarr/Prowlarr fixtures of the same shape, so it does not drop on its own — recorded honestly, as with Lidarr). No local Readarr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: CouchPotato (couchpotato). CouchPotato (an automatic movie downloader) keeps its settings in `settings.conf`, whose default per-user data directory is `~/.couchpotato` (verified 2026-12-12: a FreeNAS init script greps `api_key` out of the [core] section of settings.conf and calls the API as /api/<key>/..., and install guides state settings are saved in /home/<user>/.couchpotato). The file holds the instance API key in plain text; that key authenticates every call to the CouchPotato API. The copies `~/.couchpotato/settings.conf`, `~/.config/couchpotato/settings.conf` and `~/.config/CouchPotato/settings.conf` are scanned; no existing target reached these files. A new `couchpotato_api_key` pattern is anchored on the `api_key =` line shape and captures the 32-hexadecimal-character key (the line shape is shared with Tautulli, Mylar3, LazyLibrarian, Headphones and SickChill, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .couchpotato/settings.conf; the mutation check confirms both the expected pair (settings.conf, couchpotato_api_key) and the `--only couchpotato` check fail when the target wiring is broken. No local CouchPotato configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Listenarr (listenarr). Listenarr (an audiobook and ebook manager in the *arr style) keeps all of its data under `~/.config/Listenarr`, and its configuration in `config/config.json` inside that tree; QuickBox's Listenarr documentation (verified 2026-12-12) states that config.json holds the port, URL path, bind address, API key and authentication setting, and reads the API key back with `jq -r .ApiKey /home/username/.config/Listenarr/config/config.json`. The key is generated on first start and stored in plain text as the top-level `ApiKey` value. The per-user copies `~/.config/Listenarr/config/config.json` and `~/.config/listenarr/config/config.json` are scanned; no existing target reached these files. The stored key is caught by the dedicated `listenarr_api_key` pattern anchored on the JSON ApiKey shape. Fixtures plant a dummy credential in a fixture `.config/Listenarr/config/config.json`; the mutation check confirms the expected pair (config.json, listenarr_api_key) and the `--only listenarr` check fail when the target wiring is broken. No local Listenarr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Jellyseerr (jellyseerr). Jellyseerr (unified into Seerr, a media request manager for Jellyfin, Emby and Plex) keeps its primary application settings in `settings.json` inside its config directory; the Seerr Helm chart (verified 2026-12-12) states Seerr generates its API key and keeps it in settings.json, and app profiles (verified 2026-12-12) state settings.json holds the media-server and *arr connections including API keys, so the file contains credentials. QuickBox installs Jellyseerr per user with a config/ directory holding settings.json. The per-user copies `~/.config/Jellyseerr/settings.json` and `~/.config/jellyseerr/settings.json` are scanned; no existing target reached these files. The stored key is caught by the dedicated `jellyseerr_api_key` pattern anchored on the JSON apiKey shape. Fixtures plant a dummy credential in a fixture `.config/Jellyseerr/settings.json`; the mutation check confirms the expected pair (settings.json, jellyseerr_api_key) and the `--only jellyseerr` check fail when the target wiring is broken. No local Jellyseerr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: gallery-dl (gallerydl). gallery-dl (a command-line image-gallery downloader) reads per-user configuration from JSON files; the gallery-dl.conf man page (verified 2026-12-12) lists $HOME/.config/gallery-dl/config.json and $HOME/.gallery-dl.conf as the per-user configuration locations, and its example configuration stores an extractor username/password pair in plaintext plus Flickr OAuth access-token / access-token-secret values. The per-user copies `~/.config/gallery-dl/config.json` and `~/.gallery-dl.conf` are scanned; no existing target reached these files. The stored password is caught by the dedicated `gallerydl_password` pattern anchored on the JSON password shape. Fixtures plant a dummy credential in a fixture `.config/gallery-dl/config.json`; the mutation check confirms the expected pair (config.json, gallerydl_password) and the `--only gallerydl` check fail when the target wiring is broken. No local gallery-dl configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Newsboat (newsboat). Newsboat (a text-terminal RSS/Atom feed reader) reads its configuration from a config file stored next to the urls file; the newsboat(1) man page (verified 2026-12-12) documents freshrss-password and feedhq-password as plaintext <password> options in that file, with passwordeval / passwordfile offered as the more secure alternatives. The per-user copies `~/.newsboat/config` and `~/.config/newsboat/config` are scanned; no existing target reached these files. The stored password is caught by the dedicated `newsboat_password` pattern anchored on the freshrss-/feedhq-password option shape. Fixtures plant a dummy credential in a fixture `.newsboat/config`; the mutation check confirms the expected pair (config, newsboat_password) and the `--only newsboat` check fail when the target wiring is broken. No local Newsboat configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Overseerr (overseerr). Overseerr (a media request manager for Plex, unified into Seerr, with existing installs still in the field) keeps its primary application settings in `settings.json` inside its config directory; guides verified 2026-12-12 read the instance API key from `config/overseerr/settings.json` -> `main.apiKey`, the Overseerr API documentation states sign-in is possible with the generated API key via the `X-Api-Key` header, client documentation warns the key gives full control of the instance, and config guides state settings.json in the config folder also holds the integration (Plex / *arr) API keys. QuickBox installs Overseerr per user (a per-user systemd service). The per-user copies `~/.config/Overseerr/settings.json` and `~/.config/overseerr/settings.json` are scanned; no existing target reached these files (the jellyseerr target scans the Jellyseerr / Seerr folders only). The stored key is caught by the dedicated `overseerr_api_key` pattern anchored on the JSON apiKey shape (the regex matches the jellyseerr one under its own name, as the *arr pattern pairs already do). Fixtures plant a dummy credential in a fixture `.config/Overseerr/settings.json`; the mutation check confirms the `--only overseerr` check fails when the target wiring is broken (the expected pair (settings.json, overseerr_api_key) is also satisfiable by the Jellyseerr fixture of the same shape, so it does not drop on its own — recorded honestly, as with Readarr). No local Overseerr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Kavita (kavita). Kavita (a reading server for manga, comics, books and magazines) keeps its server settings in `appsettings.json` inside a `config/` directory; Kavita's configuration documentation (verified 2026-12-12) states server settings are persisted in config/appsettings.json and the `TokenKey` property in that file is the JWT signing key, auto-generated on first boot (a 256-byte random value, Base64-encoded with forward slashes removed) and not exposed in the settings UI for security reasons. QuickBox installs Kavita per user with its data under ~/.config/Kavita (its reinstall note states ~/.config/Kavita holds the Kavita database), and a seedbox guide likewise places Kavita's database and settings in ~/.config/kavita. The per-user copies `~/.config/Kavita/config/appsettings.json` and `~/.config/kavita/config/appsettings.json` are scanned, plus `~/.config/Kavita/appsettings.json` in case the config folder is the data directory itself; no existing target reached these files. The stored key is caught by the dedicated `kavita_token_key` pattern anchored on the JSON TokenKey shape. Fixtures plant a dummy credential in a fixture `.config/Kavita/config/appsettings.json`; the mutation check confirms the expected pair (appsettings.json, kavita_token_key) and the `--only kavita` check fail when the target wiring is broken. No local Kavita configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Komga (komga). Komga (a media server for comics, manga and ebooks) keeps its configuration in `application.yml`; Komga's own FAQ (verified 2026-12-12) places its default per-user data in `~/.komga` (the database is `~/.komga/database.sqlite`), and QuickBox's Komga documentation (verified 2026-12-12) stores configuration and data under `~/.config/Komga`, listing application.yml there. Komga's own social-login documentation instructs users to put their OAuth2 / OpenID Connect provider's Client Secret into that application.yml as the plain-text `client-secret:` value (examples for Google, Facebook, GitHub and Keycloak). The per-user copies `~/.komga/application.yml`, `~/.config/Komga/application.yml` and `~/.config/komga/application.yml` are scanned; no existing target reached these files. The stored secret is caught by the existing `generic_assignment` pattern on the client-secret assignment. Fixtures plant a dummy credential in a fixture `.config/Komga/application.yml`; the mutation check confirms the expected pair (application.yml, generic_assignment) and the `--only komga` check fail when the target wiring is broken. No local Komga configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Glances (glances). Glances reads exactly one configuration file, `glances.conf`, and the per-user copy is the first existing file of `$XDG_CONFIG_HOME/glances/glances.conf` (`~/.config/glances/glances.conf` when XDG_CONFIG_HOME is not set), per the Glances configuration documentation (verified 2026-12-12). The file is ini syntax; the `[outputs]` server password is a PBKDF2 hash, but other credentials in the same file are plain text: export sections hold the target service password (the documentation's own `[influxdb]` example sets `password=` in the clear), and the `[outputs]` `jwt_secret_key` (a signing secret of at least 32 characters) and `ssl_keyfile_password` are plain text. No existing target reached this file. The stored values are caught by the existing `generic_assignment` pattern on the password / secret assignments. Fixtures plant a dummy credential in a fixture `.config/glances/glances.conf`; the mutation check confirms the expected pair (glances.conf, generic_assignment) and the `--only glances` check fail when the target wiring is broken. No local Glances configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Notifiarr (notifiarr). Notifiarr (the unified client for Notifiarr.com, connecting a media server stack to the Notifiarr web service) keeps its configuration in `notifiarr.conf`, which for a per-user QuickBox install lives in `~/.config/Notifiarr/config` (verified 2026-12-12 in QuickBox's Notifiarr documentation), and the upstream macOS app creates `~/.notifiarr/notifiarr.conf` on first run. The file holds the `api_key` copied from the user's notifiarr.com account in plain text; that key authorizes bi-directional communication between the client and the service (the upstream example configuration `examples/notifiarr.conf.example` and its config template define `api_key` that way, and the upstream install script matches it as a 36-character hex-and-dash token). The per-user copies `~/.config/Notifiarr/config/notifiarr.conf` and `~/.notifiarr/notifiarr.conf` are scanned; no existing target reached these files. A new `notifiarr_api_key` pattern is anchored on the `api_key =` line shape and captures the UUID-shaped (8-4-4-4-12 hex) token. Fixtures plant a dummy key in a fixture .config/Notifiarr/config/notifiarr.conf; the mutation check confirms the expected pair (notifiarr.conf, notifiarr_api_key) and the `--only notifiarr` check fail when the target wiring is broken. No local Notifiarr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: autobrr (autobrr). autobrr (a torrent/Usenet download automation tool, the maintained successor to autodl-irssi) keeps its configuration in `config.toml`, which for a per-user install lives in `~/.config/autobrr` (verified 2026-12-12: autobrr's official systemd unit runs it with --config=/home/%i/.config/autobrr/, its official configuration documentation shows custom definitions under ~/.config/autobrr, and QuickBox installs use ~/.config/Autobrr). On first run autobrr generates a random session secret and writes it into config.toml as the `sessionSecret` value in plain text (its domain Config struct defines the toml key `sessionSecret` as the secret for session encryption, randomly generated when not provided); that secret encrypts session cookies, and the same file can also hold an OIDC client secret. The per-user copies `~/.config/autobrr/config.toml` and `~/.config/Autobrr/config.toml` are scanned; no existing target reached these files. A new `autobrr_session_secret` pattern is anchored on the `sessionSecret =` line shape and captures a double-quoted alphanumeric token of at least 16 characters (dashes and underscores also allowed). Fixtures plant a dummy secret in a fixture .config/autobrr/config.toml; the mutation check confirms the expected pair (config.toml, autobrr_session_secret) and the `--only autobrr` check fail when the target wiring is broken. No local autobrr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: NZBHydra2 (nzbhydra). NZBHydra2 (a meta search / indexer proxy for Newznab and Torznab indexers) keeps its main configuration in `nzbhydra.yml`, which for a per-user install lives in `~/.config/NZBHydra2` (verified 2026-12-12: QuickBox documentation lists nzbhydra.yml in ~/.config/NZBHydra2 as the main configuration file, reads other settings back from that file under the `main:` section, and states the instance API key shown under Config -> Main -> API Key is stored as `apiKey` in that file). The file holds the instance API key in plain text; that key authenticates API calls to the instance, and the same file also holds the API keys of every configured indexer. The per-user copies `~/.config/NZBHydra2/nzbhydra.yml` and `~/.config/nzbhydra2/nzbhydra.yml` are scanned; no existing target reached these files. A new `nzbhydra_api_key` pattern is anchored on the `apiKey:` line shape and captures an alphanumeric token of at least 16 characters (dashes and underscores also allowed), optionally quoted. Fixtures plant a dummy key in a fixture .config/NZBHydra2/nzbhydra.yml; the mutation check confirms the expected pair (nzbhydra.yml, nzbhydra_api_key) and the `--only nzbhydra` check fail when the target wiring is broken. No local NZBHydra2 configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Navidrome (navidrome). Navidrome loads its configuration from a `navidrome.toml` file (verified 2026-12-12: Navidrome's configuration documentation states it tries navidrome.toml in the current working directory, its examples assume the file was created in the user's home directory, and it lists the `LastFM.Secret` option as the Last.fm API Secret alongside `LastFM.ApiKey`; the XDG-style location `~/.config/navidrome/navidrome.toml` is also in common use). The file holds the Last.fm API secret in plain text as the `LastFM.Secret` option. The per-user copies `~/navidrome.toml` and `~/.config/navidrome/navidrome.toml` are scanned; no existing target reached these files. A new `navidrome_lastfm_secret` pattern is anchored on the `LastFM.Secret =` line shape and captures the 32-hexadecimal-character secret. Fixtures plant a dummy secret in a fixture navidrome.toml; the mutation check confirms the expected pair (navidrome.toml, navidrome_lastfm_secret) and the `--only navidrome` check fail when the target wiring is broken. No local Navidrome configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Plex Media Server (plex). Plex Media Server keeps its server preferences in `Preferences.xml`, which on Linux lives in $PLEX_HOME/Library/Application Support/Plex Media Server/ (verified 2026-12-12: Plex token documentation lists that path and the PlexOnlineToken value; for a per-user install $PLEX_HOME is under the user's home, and the macOS layout uses the same Library/Application Support path under the home). The file holds the account token in plain text as the `PlexOnlineToken` XML attribute; that token authenticates the server and API clients using the X-Plex-Token header. The per-user copy `~/Library/Application Support/Plex Media Server/Preferences.xml` is scanned; no existing target reached this file. A new `plex_token` pattern is anchored on the `PlexOnlineToken="` attribute shape and captures the 20-character token (documented example tokens are 20 alphanumeric characters; underscore and hyphen are also accepted). Fixtures plant a dummy token in a fixture Preferences.xml; the mutation check confirms the expected pair (Preferences.xml, plex_token) and the `--only plex` check fail when the target wiring is broken. No local Plex configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Medusa (medusa). Medusa (a video file manager for TV shows, a SickBeard fork) keeps its settings in `config.ini`, which for a per-user install lives in `~/.config/Medusa` (verified 2026-12-12: QuickBox docs state Medusa stores its configuration in /home/username/.config/Medusa/config.ini and that the API key is the `api_key` value in that file, read back by their dashboard from the same file). The file holds the instance API key in plain text; that key authenticates every call to the Medusa API. The per-user copies `~/.config/Medusa/config.ini` and `~/.config/medusa/config.ini` are scanned; no existing target reached these files. A new `medusa_api_key` pattern is anchored on the `api_key =` line shape and captures the 32-hexadecimal-character key (the line shape is shared with Tautulli, Mylar3, LazyLibrarian, Headphones, SickChill and CouchPotato, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/Medusa/config.ini; the mutation check confirms the `--only medusa` check fails when the target wiring is broken (the expected pair (config.ini, medusa_api_key) is also satisfied by the same-shaped fixtures of the other api_key targets, as recorded for Headphones and SickChill). No local Medusa configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: SickChill (sickchill). SickChill (an automatic video library manager for TV shows) keeps its settings in `config.ini`, which for a per-user install lives in `~/.config/SickChill` (verified 2026-12-12: QuickBox docs state SickChill stores its configuration in /home/username/.config/SickChill/config.ini and that the API key is the `api_key` value in that file; their nginx API route disables basic auth, so API access relies on the SickChill API key). The file holds the instance API key in plain text; that key authenticates every call to the SickChill API. The per-user copies `~/.config/SickChill/config.ini` and `~/.config/sickchill/config.ini` are scanned; no existing target reached these files. A new `sickchill_api_key` pattern is anchored on the `api_key =` line shape and captures the 32-hexadecimal-character key (the line shape is shared with Tautulli, Mylar3, LazyLibrarian and Headphones, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/SickChill/config.ini; the mutation check confirms the `--only sickchill` check fails when the target wiring is broken (the expected pair (config.ini, sickchill_api_key) is also satisfied by the same-shaped fixtures of the other api_key targets, as recorded for Headphones). No local SickChill configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Headphones (headphones). Headphones (an automated music downloader for NZB and torrent sources) keeps its settings in `config.ini`, which for a per-user install lives in `~/.config/Headphones` (verified 2026-12-12: QuickBox docs state the service runs as the user with working directory /home/username/.config/Headphones and read the API key back with `grep -m1 '^api_key' /home/username/.config/Headphones/config.ini`). The file holds the instance API key in plain text; that key authenticates every call to the Headphones API. The per-user copies `~/.config/Headphones/config.ini` and `~/.config/headphones/config.ini` are scanned; no existing target reached these files. A new `headphones_api_key` pattern is anchored on the `api_key =` line shape and captures the 32-hexadecimal-character key (the line shape is shared with Tautulli, Mylar3 and LazyLibrarian, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/Headphones/config.ini; the mutation check confirms the new (`config.ini`, `headphones_api_key`) expected pair and the `--only headphones` check fail when the target wiring is broken. No local Headphones configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: LazyLibrarian (lazylibrarian). LazyLibrarian (a SickBeard, CouchPotato, Headphones-like application for ebooks, audiobooks and magazines) keeps its settings in `config.ini`, which for a per-user install lives in `~/.config/LazyLibrarian` (verified 2026-12-12: QuickBox docs state "Configuration lives at /home/username/.config/LazyLibrarian/config.ini" and that the dashboard reads the API key from the `api_key =` line of the same file). The file holds the instance API key in plain text; that key authenticates every call to the LazyLibrarian API. The per-user copies `~/.config/LazyLibrarian/config.ini` and `~/.config/lazylibrarian/config.ini` are scanned; no existing target reached these files. A new `lazylibrarian_api_key` pattern is anchored on the `api_key =` line shape and captures the 32-hexadecimal-character key (the line shape is shared with Tautulli and Mylar3, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/LazyLibrarian/config.ini; the mutation check confirms the new (`config.ini`, `lazylibrarian_api_key`) expected pair and the `--only lazylibrarian` check fail when the target wiring is broken. No local LazyLibrarian configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Whisparr (whisparr). Whisparr (a community *arr app for adult video libraries; v2 is Sonarr-based and v3/Eros is Radarr-based) keeps its host settings in `config.xml`, which on Linux lives in the per-user appdata folder `~/.config/Whisparr` (verified 2026-12-12: the Pulsed Media wiki builds config.xml with an `<ApiKey>` element whose value is `openssl rand -hex 16`, selfhost.directory's Whisparr FAQ says to edit config.xml in the AppData directory, and the other *arr apps use `~/.config/<App>` as their Linux appdata folder). The key grants full admin access to the instance and is stored in plain text. The per-user copies `~/.config/Whisparr/config.xml` and `~/.config/whisparr/config.xml` are scanned; no existing target reached these files. A new `whisparr_api_key` pattern is anchored on the `<ApiKey>` element shape and captures the 32-hexadecimal-character key (the element shape is shared with Sonarr/Radarr/Lidarr/Prowlarr/Readarr, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/Whisparr/config.xml; the mutation check confirms the `--only whisparr` check fails when the target wiring is broken (the expected pair (config.xml, whisparr_api_key) is also satisfiable by the Sonarr/Radarr/Lidarr/Prowlarr/Readarr fixtures of the same shape, so it does not drop on its own — recorded honestly, as with Lidarr). No local Whisparr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Mylar3 (mylar3). Mylar3 (an automated comic book downloader for NZB and torrent workflows) keeps its settings in `config.ini`, which on Linux lives in the per-user config folder `~/.config/Mylar3` (verified 2026-12-12: QuickBox docs state the API key is the `api_key` value in `~/.config/Mylar3/config.ini` and list the same file as holding the Mylar3 settings and api_key). The key authenticates to the Mylar3 HTTP API and is stored in plain text. The per-user copies `~/.config/Mylar3/config.ini` and `~/.config/mylar3/config.ini` are scanned; no existing target reached these files. A new `mylar3_api_key` pattern is anchored on the `api_key =` line shape and captures the 32-hexadecimal-character key (the line shape is shared with Tautulli, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/Mylar3/config.ini; the mutation check confirms the `--only mylar3` check fails when the target wiring is broken (the expected pair (config.ini, mylar3_api_key) is also satisfiable by the Tautulli fixture of the same shape, so it does not drop on its own — recorded honestly, as with Lidarr). No local Mylar3 configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Prowlarr (prowlarr). Prowlarr (a Servarr app, the indexer manager for the *arr suite) keeps its host settings in `config.xml`, which on Linux lives in the per-user appdata folder `~/.config/Prowlarr` (verified 2026-12-12: QuickBox docs read the branch and port back from `~/.config/Prowlarr/config.xml`, and guides show `grep ApiKey` on the Prowlarr config.xml as the way to read the key back when the web UI is unreachable). The key grants full admin access to the instance and is stored in plain text. The per-user copies `~/.config/Prowlarr/config.xml` and `~/.config/prowlarr/config.xml` are scanned; no existing target reached these files. A new `prowlarr_api_key` pattern is anchored on the `<ApiKey>` element shape and captures the 32-hexadecimal-character key (the element shape is shared with Sonarr/Radarr/Lidarr, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/Prowlarr/config.xml; the mutation check confirms the `--only prowlarr` check fails when the target wiring is broken (the expected pair (config.xml, prowlarr_api_key) is also satisfiable by the Sonarr/Radarr/Lidarr fixtures of the same shape, so it does not drop on its own — recorded honestly, as with Lidarr). No local Prowlarr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Lidarr (lidarr). Lidarr (a Servarr app, the music counterpart of Sonarr) keeps its host settings in `config.xml`, which on Linux lives in the per-user appdata folder `~/.config/Lidarr` (verified 2026-12-12: QuickBox docs locate the port in `~/.config/Lidarr/config.xml`, its full backup holds the `/home/username/.config/Lidarr/` folder including `config.xml`, and Servarr-suite examples show config.xml carrying an `<ApiKey>` element). The key grants full admin access to the instance and is stored in plain text. The per-user copies `~/.config/Lidarr/config.xml` and `~/.config/lidarr/config.xml` are scanned; no existing target reached these files. A new `lidarr_api_key` pattern is anchored on the `<ApiKey>` element shape and captures the 32-hexadecimal-character key (the element shape is shared with Sonarr/Radarr, so the regex matches theirs under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/Lidarr/config.xml; the mutation check confirms the `--only lidarr` check fails when the target wiring is broken (the expected pair (config.xml, lidarr_api_key) is also satisfiable by the Sonarr/Radarr fixtures of the same shape, so it does not drop on its own — recorded honestly, as with Radarr). No local Lidarr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Radarr (radarr). Radarr (a Servarr app, the movie counterpart of Sonarr) keeps its host settings in `config.xml`, which on Linux lives in the per-user appdata folder `~/.config/Radarr` (verified 2026-12-12: guides read the key back with `grep -i apikey ~/.config/Radarr/config.xml`, and the config.xml `<ApiKey>` element is the same key shown under Settings > General > Security). The key grants full admin access to the instance and is stored in plain text. The per-user copies `~/.config/Radarr/config.xml` and `~/.config/radarr/config.xml` are scanned; no existing target reached these files. A new `radarr_api_key` pattern is anchored on the `<ApiKey>` element shape and captures the 32-hexadecimal-character key (the element shape is shared with Sonarr, so the regex matches `sonarr_api_key`'s under its own name, as the msmtp/mpop and clickhouse/pidgin pattern pairs already do). Fixtures plant a dummy key in a fixture .config/Radarr/config.xml; the mutation check confirms the new (`config.xml`, `radarr_api_key`) expected pair and the `--only radarr` check fail when the target wiring is broken. No local Radarr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Bazarr (bazarr). Bazarr (a subtitle companion to Sonarr and Radarr) keeps its settings in `config.yaml`, which for a per-user install lives in `~/.config/Bazarr/config` (verified 2026-12-12: QuickBox docs read the port back from `~/.config/Bazarr/config/config.yaml` and the API key with `grep -m1 'apikey:'` on the same file). The file holds the instance API key on an `apikey:` line under the auth section in plain text; that key authenticates every call to the Bazarr API. The per-user copies `~/.config/Bazarr/config/config.yaml` and `~/.config/bazarr/config/config.yaml` are scanned; no existing target reached these files. A new `bazarr_api_key` pattern is anchored on the `apikey:` line shape and captures the 32-hexadecimal-character key. Fixtures plant a dummy key in a fixture .config/Bazarr/config/config.yaml; the mutation check confirms the new (`config.yaml`, `bazarr_api_key`) expected pair and the `--only bazarr` check fail when the target wiring is broken. No local Bazarr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Tautulli (tautulli). Tautulli (a Plex monitoring app) keeps its settings in `config.ini`, which for a per-user install lives in `~/.config/Tautulli` (guides verified 2026-12-12 read `http_port` back from `~/.config/Tautulli/config.ini` and state the per-user service data stays under `~/.config/Tautulli/`). The file holds the instance API key on an `api_key = ...` line in plain text: Tautulli's own source generates the key with generate_uuid() when empty and writes it to the config file, and the key authenticates every call to the Tautulli API. The per-user copies `~/.config/Tautulli/config.ini` and `~/.config/tautulli/config.ini` are scanned; no existing target reached these files. A new `tautulli_api_key` pattern is anchored on the `api_key` line shape and captures the 32-hexadecimal-character key. Fixtures plant a dummy key in a fixture .config/Tautulli/config.ini; the mutation check confirms the new (`config.ini`, `tautulli_api_key`) expected pair and the `--only tautulli` check fail when the target wiring is broken. No local Tautulli configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Sonarr (sonarr). Sonarr (a Servarr app) keeps its host settings in `config.xml`, which on Linux lives in the per-user appdata folder `~/.config/Sonarr` (verified 2026-12-12: guides read the key back with `grep -i apikey ~/.config/Sonarr/config.xml`, and the config.xml `<ApiKey>` element is the same key shown under Settings > General > Security). The key grants full admin access to the instance and is stored in plain text. The per-user copies `~/.config/Sonarr/config.xml` and `~/.config/sonarr/config.xml` are scanned; no existing target reached these files (the clickhouse target scans different config.xml paths and a different element). A new `sonarr_api_key` pattern is anchored on the `<ApiKey>` element shape and captures the 32-hexadecimal-character key. Fixtures plant a dummy key in a fixture .config/Sonarr/config.xml; the mutation check confirms the new (`config.xml`, `sonarr_api_key`) expected pair and the `--only sonarr` check fail when the target wiring is broken. No local Sonarr configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: NZBGet (nzbget). NZBGet keeps all of its settings in one configuration file, which on POSIX is put at `~/.nzbget` (NZBGet's sample configuration file, verified 2026-12-12, lists `~/.nzbget` and `/etc/nzbget.conf` as the POSIX locations, documents `ServerN.Password` as the news-server authentication password and `ControlPassword` as the password the NZBGet server and remote clients / web interface use, all in plain text). The per-user copies `~/.nzbget`, `~/nzbget.conf` and `~/.config/nzbget/nzbget.conf` are scanned; no existing target reached these files. A new `nzbget_password` pattern is anchored on the `ControlPassword` / `RestrictedPassword` / `ServerN.Password` line shapes. Fixtures plant a dummy password in a fixture .nzbget; the mutation check confirms the new (`.nzbget`, `nzbget_password`) expected pair and the `--only nzbget` check fail when the target wiring is broken. No local NZBGet configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: SABnzbd (sabnzbd). SABnzbd keeps all of its settings in `sabnzbd.ini`, which on Linux lives in `~/.sabnzbd` (SABnzbd's official wiki, verified 2026-12-12, states the API key is stored in sabnzbd.ini under `[misc]` as `api_key =`, that the same section holds the NZB key, and that the file also holds the web-interface username/password in plain text; the wiki's HTTPS page places the admin folder at `~/.sabnzbd/admin/`, inside the folder holding sabnzbd.ini). No existing target reached this file. A new `sabnzbd_api_key` pattern is anchored on the `api_key` / `nzb_key` line shape and captures the 32-hexadecimal-character key. Fixtures plant a dummy key in a fixture .sabnzbd/sabnzbd.ini; the mutation check confirms the new (`sabnzbd.ini`, `sabnzbd_api_key`) expected pair and the `--only sabnzbd` check fail when the target wiring is broken. No local SABnzbd configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Deluge (deluge). Deluge's daemon authenticates clients against the `auth` file in its config folder, `~/.config/deluge/auth` (Deluge's official UserGuide/Authentication page, verified 2026-12-12, states each line is a username:password:level tuple in plaintext and that a 'localclient' entry always exists for local UIs; the ThinClient guide shows appending entries to `~/.config/deluge/auth`). The password is separated by colons only, with no `=` or quote, so generic_assignment cannot fire on it. No existing target reached this file. A new `deluge_password` pattern is anchored on the username:password:level line shape and captures the second field. Fixtures plant a dummy password in a fixture .config/deluge/auth; the mutation check confirms the new (`auth`, `deluge_password`) expected pair and the `--only deluge` check fail when the target wiring is broken. No local Deluge configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: davfs2 (davfs2). davfs2 (mount.davfs) reads its secrets file from `~/.davfs2/secrets` by default (davfs2.conf(5) man page, verified 2026-12-12; the man page states the file holds the credentials for servers and the proxy and must be readable and writable by the owner only, mode 600), and each line carries a URL, a username and the server password in plain text, separated by whitespace only (line shape per the ArchWiki davfs2 page). No `=` or quote is present, so generic_assignment cannot fire on it. No existing target reached this file. A new `davfs2_password` pattern is anchored on the line-initial URL and captures the third field. Fixtures plant a dummy password in a fixture .davfs2/secrets; the mutation check confirms the new (`secrets`, `davfs2_password`) expected pair and the `--only davfs2` check fail when the target wiring is broken. No local davfs2 configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: sitecopy (sitecopy). sitecopy reads its run control file from `~/.sitecopyrc` by default (sitecopy(1) man page, verified 2026-12-12; the man page instructs creating it with mode 600 because it holds credentials), and each site definition carries an indented `password ...` line holding the site's FTP / SFTP / WebDAV password in plain text (the man page's --debug keyword list names `cleartext` as "Display passwords in plain text"). The value is separated from the keyword by whitespace only, so generic_assignment cannot fire on it. No existing target reached this file. A new `sitecopy_password` pattern is anchored on the line-initial `password` keyword in that file shape. Fixtures plant a dummy password in a fixture .sitecopyrc; the mutation check confirms the new (`.sitecopyrc`, `sitecopy_password`) expected pair and the `--only sitecopy` check fail when the target wiring is broken. No local sitecopy configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: ZNC (znc). ZNC reads its configuration from `~/.znc/configs/znc.conf` (znc(1) man page FILES section, verified 2026-12-12), and each `<User>` block carries a `<Pass password>` block with `Method = sha256`, a 64-hex-digit salted `Hash` and a `Salt` for the password clients use to connect to the bouncer. A salted SHA-256 password hash is an offline-crackable leftover credential. No existing target reached this file. A new `znc_password_hash` pattern is anchored on the whole `<Pass password>` block shape in that file. Fixtures plant a dummy hash in a fixture znc.conf; the mutation check confirms the new (`znc.conf`, `znc_password_hash`) expected pair and the `--only znc` check fail when the target wiring is broken. No local ZNC configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Psi / Psi+ (psi). Psi stores each profile's accounts in `accounts.xml` under `profiles/default/` inside its configuration directory (`~/.config/psi/`, legacy `~/.psi/`, Psi+ `~/.config/psi+/`, some builds `~/.local/share/psi/`; verified 2026-12-12), and the `<password>` element holds the password encoded by `encodePassword()` in src/common.cpp: each character XORed with a key character and printed as a 4-digit hexadecimal number, which is trivially reversible. No existing target reached any of these files. A new `psi_password` pattern is anchored on the `<password>` element with a hex-only body in that file shape. Fixtures plant a dummy hex-encoded password in a fixture accounts.xml; the mutation check confirms the new (`accounts.xml`, `psi_password`) expected pair and the `--only psi` check fail when the target wiring is broken. No local Psi configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Profanity (profanity). Per the profanity-account(1) man page (verified 2026-12-12), a password set with `/account set <account> password <password>` is currently stored in plaintext if set. Profanity keeps its accounts as a GKeyFile-style INI file named `accounts` under its XDG data directory, `~/.local/share/profanity/accounts` (the same data directory used for its logs and chat database per the 0.9.0 release notes). No existing target reached that file. A new `profanity_password` pattern is anchored on the bare `password=` key at line start in that file shape. Fixtures plant a dummy password in a fixture accounts file; the mutation check confirms the new (`accounts`, `profanity_password`) expected pair and the `--only profanity` check fail when the target wiring is broken. No local Profanity configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Mcabber (mcabber). Per the mcabber(1) man page (verified 2026-12-12), mcabber reads its configuration from `~/.mcabber/mcabberrc` by default, with `~/.config/mcabber/mcabberrc` as an XDG alternate and `~/.mcabberrc` as a fallback, and the sample mcabberrc stores the Jabber account password in plaintext as `set password = ...` (the sample itself notes `password_eval` exists to avoid writing plain passwords into config files). No existing target reached any of these files. A new `mcabber_password` pattern is anchored on the `set ` prefix, which distinguishes this shape from other `password = ...` assignments. Fixtures plant a dummy password in a fixture mcabberrc; the mutation check confirms the new (`mcabberrc`, `mcabber_password`) expected pair and the `--only mcabber` check fail when the target wiring is broken. No local mcabber configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: lftp (lftp). Per the lftp man page (verified 2026-12-12), lftp stores its bookmarks in `~/.local/share/lftp/bookmarks` (legacy: `~/.lftp/bookmarks`), and with `set bmk:save-passwords yes` the password of a bookmarked URL is saved in plain text in that file as the userinfo segment of the bookmark URL (`<name> ftp://user:password@host/...`). No existing target reached either file. The line does not start with the URL and the schemes are transfer schemes, so neither `git_credentials_password` (line-initial http) nor `database_connection_url` (database schemes) fires; a new `lftp_password` pattern is anchored on the bookmark name plus a transfer-scheme URL. Fixtures plant a dummy password in a fixture bookmarks file; the mutation check confirms the new (`bookmarks`, `lftp_password`) expected pair and the `--only lftp` check fail when the target wiring is broken. No local lftp configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: FileZilla (filezilla). Per the FileZilla documentation and the saved-site file format (verified 2026-12-12), FileZilla keeps its settings under `~/.config/filezilla` on Linux and macOS (older versions used `~/.filezilla`), saved Site Manager entries live in `sitemanager.xml`, and Quickconnect history lives in `recentservers.xml`. Each entry's password is the body of a `<Pass>` element, stored only base64-encoded by default (plaintext in older versions) unless the user enabled the optional master password. No existing target reached any of these files. The password is a bare base64-alphabet string with no assignment shape, so a new `filezilla_password` pattern is anchored on the `<Pass>` element, admitting the documented `encoding="base64"` attribute. Fixtures plant a dummy password in a fixture sitemanager.xml; the mutation check confirms the new (`sitemanager.xml`, `filezilla_password`) expected pair and the `--only filezilla` check fail when the target wiring is broken. No local FileZilla configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: HexChat (hexchat). Per the HexChat documentation (settings page and FAQ, verified 2026-12-12), HexChat keeps its configuration as plaintext files under `~/.config/hexchat`, and the network list `servlist.conf` stores each network's password in plaintext as a bare `P=<password>` line — the field written by `servlist_save` in HexChat's `src/common/servlist.c`, whose value takes a `username:password` or bare password form per the settings documentation. The predecessor XChat used the same format at `~/.xchat2/servlist_.conf` (documented in the HexChat FAQ's migration section), so that leftover is scanned too. No existing target reached either file. No other servlist key starts a line with `P=`, so a new `hexchat_password` pattern is anchored on the line-initial `P=` key, with the colon admitted so the documented username:password form is captured whole. Fixtures plant a dummy password in a fixture servlist.conf; the mutation check confirms the new (`servlist.conf`, `hexchat_password`) expected pair and the `--only hexchat` check fail when the target wiring is broken. No local HexChat configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Irssi (irssi). Per the Irssi documentation and configuration examples (verified 2026-12-12), Irssi keeps its configuration in `~/.irssi/config`, and each entry in the `servers` list holds the server password in plaintext as `password = "...";` (the same field carries bouncer credentials). No existing target reached that file. The password has no prefix or format of its own, so a new `irssi_password` pattern is anchored on the quoted value terminated by a semicolon, which distinguishes the Irssi shape from other `password = "..."` assignments. Fixtures plant a dummy password in a fixture .irssi/config; the mutation check confirms the new (`config`, `irssi_password`) expected pair and the `--only irssi` check fail when the target wiring is broken. No local Irssi configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: WeeChat (weechat). Per the WeeChat man page and user documentation (weechat.org, verified 2026-12-11), the IRC plugin configuration file is `~/.config/weechat/irc.conf` (legacy `~/.weechat/irc.conf`), and server entries hold the server password and SASL password in plaintext as `<server>.password` / `<server>.sasl_password` values unless the user opts into secured data. No existing target reached that file. The key is prefixed by the server name, so a new `weechat_password` pattern is anchored on the `.password` / `.sasl_password` suffix. Fixtures plant a dummy password in a fixture irc.conf; the mutation check confirms the new (`irc.conf`, `weechat_password`) expected pair and the `--only weechat` check fail when the target wiring is broken. No local WeeChat configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Pidgin / libpurple (pidgin). Per the Pidgin developers' PlainTextPasswords page (developer.pidgin.im, verified 2026-12-11), libpurple (and therefore Pidgin and Finch) stores account passwords unencrypted in the `accounts.xml` file when the user chooses to remember a password, relying on the file being readable only by its owner; the libpurple configuration directory is `~/.purple` by default, so the file is `~/.purple/accounts.xml`. No existing target reached that file. The password is the body of a `<password>` element with no assignment shape, so `generic_assignment` cannot fire on it; a new `pidgin_password` pattern is anchored on that element. Fixtures plant a dummy password in a fixture accounts.xml; the mutation check confirms the new (`accounts.xml`, `pidgin_password`) expected pair and the `--only pidgin` check fail when the target wiring is broken. No local Pidgin configuration existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: getmail (getmail). Per the getmail configuration documentation (getmail6.org, verified 2026-12-11), getmail keeps its configuration in a directory following the XDG basedir specification (`$XDG_CONFIG_HOME/getmail/`, default `~/.config/getmail/`), with `~/.getmail/` also checked for backward compatibility, and the default rc file name is `getmailrc`. The `[retriever]` section's `password` parameter stores the mail account password in cleartext in that file (the documentation warns other users should not be able to read the contents of the directory). No existing target reached either file. The key is the bare word `password` followed by `=`, so the existing `generic_assignment` pattern fires on it and no new pattern is needed. Fixtures plant a dummy password in a fixture getmailrc; the mutation check confirms the new (`getmailrc`, `generic_assignment`) expected pair and the `--only getmail` check fail when the target wiring is broken. No local getmail config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: mpop (mpop). Per the mpop manual's Configuration file chapter (marlam.de, verified 2026-12-11), the default configuration file is `~/.mpoprc` or `$XDG_CONFIG_HOME/mpop/config` (default `~/.config/mpop/config`), and the `password` command in that file stores the POP3 authentication password in cleartext (the manual advises `passwordeval` or a key ring instead). No existing target reached either file. The password has no prefix or format of its own and the config shape separates the command and value with whitespace only (no `:` or `=`), so `generic_assignment` cannot fire on it; a new `mpop_password` pattern is anchored on that whitespace-separated `password` command line (the `passwordeval` command does not match). Fixtures plant a dummy password in a fixture .mpoprc; the mutation check confirms the new (`.mpoprc`, `mpop_password`) expected pair and the `--only mpop` check fail when the target wiring is broken. No local mpop config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: isync/mbsync (mbsync). Per the isync mbsync(1) documentation and configuration examples (verified 2026-12-11), mbsync reads `~/.mbsyncrc` by default (an XDG copy is also in use at `~/.config/isync/mbsyncrc`), and the `Pass` option in an IMAPAccount / IMAPStore section holds the IMAP account password in cleartext in that file (`PassCmd` exists precisely so users can avoid storing it there). No existing target reached either file. The key is the bare word `Pass`, which is not one of the secret-bearing components `generic_assignment` recognises (it knows `password` / `passwd`, not `pass`), and the config shape separates the option and value with whitespace only (no `:` or `=`), so a new `mbsync_password` pattern is anchored on a line starting with the exact `Pass` option followed by whitespace; `PassCmd` lines do not fire. Fixtures plant a dummy password in a fixture .mbsyncrc; the mutation check confirms the new (`.mbsyncrc`, `mbsync_password`) expected pair and the `--only mbsync` check fail when the target wiring is broken. No local .mbsyncrc existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: OfflineIMAP (offlineimap). Per the OfflineIMAP documentation and shipped example configuration (verified 2026-12-11), OfflineIMAP reads `~/.offlineimaprc` by default, and the `remotepass` option in a `[Repository ...]` section holds the IMAP account password in cleartext in that file (`remotepasseval` and `remotepassfile` exist precisely so users can avoid storing it there). No existing target reached this file. The key name ends in the bare word `pass`, which is not one of the secret-bearing components `generic_assignment` recognises (it knows `password` / `passwd`, not `pass`), so a new `offlineimap_password` pattern is anchored on the exact `remotepass` key followed by `=`; `remotepasseval` and `remotepassfile` lines do not fire. Fixtures plant a dummy password in a fixture .offlineimaprc; the mutation check confirms the new (`.offlineimaprc`, `offlineimap_password`) expected pair and the `--only offlineimap` check fail when the target wiring is broken. No local .offlineimaprc existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Mutt (mutt). Per the Mutt documentation (manual configuration variables chapter and the ArchWiki Mutt page, verified 2026-12-11), Mutt searches `~/.muttrc`, `~/.mutt/muttrc` and `$XDG_CONFIG_HOME/mutt/muttrc` (default `~/.config/mutt/muttrc`) for its configuration, and the `imap_pass` / `pop_pass` / `smtp_pass` variables hold the account passwords in cleartext in that file (the manual warns this should only be done on a fairly secure machine, since the file is readable plaintext; unset variables make Mutt prompt instead). No existing target reached any of these files. The variable names end in the bare word `pass`, which is not one of the secret-bearing components `generic_assignment` recognises (it knows `password` / `passwd`, not `pass`), so a new `mutt_password` pattern is anchored on the imap/pop/smtp `_pass` variables followed by `=` and a quoted or bare value; a `$imap_pass` variable reference does not fire. Fixtures plant a dummy password in a fixture .muttrc; the mutation check confirms the new (`.muttrc`, `mutt_password`) expected pair and the `--only mutt` check fail when the target wiring is broken. No local muttrc existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: fetchmail (fetchmail). Per the fetchmail documentation (Red Hat Deployment Guide fetchmail chapter, verified 2026-12-11), fetchmail is configured for each user through `~/.fetchmailrc` in the home directory, and its user options hold the password needed to authenticate against the mail server in cleartext, in the shape `user 'name' there with password 'secret'` (the `pass` synonym and double quotes are also documented forms; omitting the password makes fetchmail prompt at startup instead). No existing target reached that file. The password has no prefix or format of its own and is separated from the keyword by whitespace only (no `:` or `=`), so `generic_assignment` cannot fire on it; a new `fetchmail_password` pattern is anchored on the password/pass keyword followed by a quoted or bare value. Fixtures plant a dummy password in a fixture .fetchmailrc; the mutation check confirms the new (`.fetchmailrc`, `fetchmail_password`) expected pair and the `--only fetchmail` check fail when the target wiring is broken. No local fetchmail config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: msmtp (msmtp). Per the msmtp manual's Configuration files chapter (marlam.de, verified 2026-12-11), msmtp loads a user configuration file — `~/.msmtprc` is tried first, followed by `$XDG_CONFIG_HOME/msmtp/config` (default `~/.config/msmtp/config`) — and its `password` command stores the SMTP authentication password in cleartext (the manual advises `passwordeval` or a key ring instead). No existing target reached either file. The password has no prefix or format of its own and the config shape separates the command and value with whitespace only (no `:` or `=`), so `generic_assignment` cannot fire on it; a new `msmtp_password` pattern is anchored on that whitespace-separated `password` command line (the `passwordeval` command does not match). Fixtures plant a dummy password in a fixture .msmtprc; the mutation check confirms the new (`.msmtprc`, `msmtp_password`) expected pair and the `--only msmtp` check fail when the target wiring is broken. No local msmtp config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: GNU Wget startup file (wgetrc). Per the GNU Wget manual's Startup File chapter (verified 2026-12-11), Wget reads the user's startup file at `$HOME/.wgetrc` (or the file named by `WGETRC`) on every run, and its commands include `http_passwd` / `passwd` / `proxy_passwd`, which hold HTTP, FTP and proxy passwords in plaintext; the manual itself advises storing passwords in .wgetrc or .netrc and protecting those files with chmod. No existing target reached the loose home-root .wgetrc file. The stored password is caught by the existing `generic_assignment` pattern on the password assignment. Fixtures plant a dummy password in a fixture .wgetrc; the mutation check confirms the new (`.wgetrc`, `generic_assignment`) expected pair and the `--only wgetrc` check fail when the target wiring is broken. No local .wgetrc existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: SOPS age keys (sops). Per the SOPS age documentation (getsops/sops, verified 2026-12-11), sops looks for age identities in `$XDG_CONFIG_HOME/sops/age/keys.txt` (default `~/.config/sops/age/keys.txt` on Linux, `~/Library/Application Support/sops/age/keys.txt` on macOS when XDG_CONFIG_HOME is unset), and that file stores each private key in plaintext as an `AGE-SECRET-KEY-1...` line. No existing target reached either file. The stored key is caught by the existing `age_secret_key` pattern (the public key in the comment line is not matched). Fixtures plant a dummy key in a fixture .config/sops/age/keys.txt; the mutation check confirms the new (`keys.txt`, `age_secret_key`) expected pair and the `--only sops` check fail when the target wiring is broken. No local SOPS age key file existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: ClickHouse client (clickhouse). Per the official ClickHouse client documentation (clickhouse.com/docs, verified 2026-12-11), clickhouse-client reads its configuration from the first existing file among `$XDG_CONFIG_HOME/clickhouse/config.xml` (default `~/.config/clickhouse/config.xml`) and the legacy `~/.clickhouse-client/config.xml`, and the documented example stores the login password in plaintext as a `<password>` element. No existing target reached either file. The password has no prefix or format of its own and generic_assignment cannot fire on the XML element shape, so a new `clickhouse_password` pattern anchored on the `<password>` element captures it. Fixtures plant a dummy password in a fixture .clickhouse-client/config.xml; the mutation check confirms the new (`config.xml`, `clickhouse_password`) expected pair and the `--only clickhouse` check fail when the target wiring is broken. No local ClickHouse client config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Cassandra cqlsh (cassandra). Per the DataStax cqlshrc documentation (verified 2026-12-11), cqlsh reads its INI-format config from `$HOME/.cassandra/cqlshrc`, and the `[authentication]` section holds the username and password in plaintext (the docs state the contents are stored in plaintext, including passwords). No existing target reached this file. The stored password is caught by the existing `generic_assignment` pattern on the `password =` assignment. Fixtures plant a dummy password in a fixture .cassandra/cqlshrc; the mutation check confirms the new (`cqlshrc`, `generic_assignment`) expected pair and the `--only cassandra` check fail when the target wiring is broken. No local .cassandra directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: HubSpot CLI (hubspot). Per HubSpot's official personal-access-key docs (verified 2026-12-11), after `hs account auth` the personal access key is added to the global config file at `~/.hscli/config.yml` (previous global location: `~/.hubspot/config.yaml`) in plaintext under the `personalAccessKey` key. No existing target reached these files. The key has no documented prefix and its camelCase field name is not matched by `generic_assignment`, so a new `hubspot_personal_access_key` pattern is anchored to the `personalAccessKey` key of the config shape. Fixtures plant a dummy key in a fixture .hscli/config.yml; the mutation check confirms the new (`config.yml`, `hubspot_personal_access_key`) expected pair and the `--only hubspot` check fail when the target wiring is broken. No local HubSpot config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Xata CLI (xata). Per Xata CLI guides (verified 2026-12-11), after `xata auth login` the CLI stores the API key in plaintext in the global credentials file at `~/.config/xata/credentials`. No existing target reached this file. The key is caught by the existing `xata_api_key` pattern (the `xau_` prefixed form). Fixtures plant a dummy key in a fixture .config/xata/credentials; the mutation check confirms the new (`credentials`, `xata_api_key`) expected pair and the `--only xata` check fail when the target wiring is broken. No local Xata credentials file existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: LaunchDarkly CLI (ldcli). Per the LaunchDarkly CLI documentation (verified 2026-12-11), `ldcli config --set access-token ...` creates a configuration file at `$XDG_CONFIG_HOME/ldcli/config.yml` (default `~/.config/ldcli/config.yml`), and that file holds the account access token in plaintext YAML under the `access-token` key. No existing target reached this file. The token is caught by the existing `launchdarkly_access_token` pattern (the `sdk-` prefixed form). Fixtures plant a dummy token in a fixture .config/ldcli/config.yml; the mutation check confirms the new (`config.yml`, `launchdarkly_access_token`) expected pair and the `--only ldcli` check fail when the target wiring is broken. No local ldcli config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Slack CLI (slack-cli). Per Slack's official CLI documentation (Authorizing the Slack CLI, verified 2026-12-11), `slack auth login` saves the authorization data to `~/.slack/credentials.json`, and that file holds the workspace access token in plaintext JSON. No existing target reached this file. The token is caught by the existing `slack_configuration_access_token` pattern (the `xoxe.xoxp-` configuration-token form). Fixtures plant a dummy token in a fixture .slack/credentials.json; the mutation check confirms the new (`credentials.json`, `slack_configuration_access_token`) expected pair and the `--only slack-cli` check fail when the target wiring is broken. No local .slack directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: GitLab Runner (gitlab-runner). Per GitLab Runner's official advanced-configuration documentation (verified 2026-12-11), when the runner runs as a regular user its config file is `~/.gitlab-runner/config.toml`, and registration writes each runner's authentication token into that file in plaintext under the `[[runners]]` `token` key. No existing target reached this file. The token is caught by the existing `gitlab_runner_token` pattern (the `glrt-` prefixed form). Fixtures plant a dummy token in a fixture .gitlab-runner/config.toml; the mutation check confirms the new (`config.toml`, `gitlab_runner_token`) expected pair and the `--only gitlab-runner` check fail when the target wiring is broken. No local .gitlab-runner directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: New Relic CLI (newrelic). Per New Relic's official CLI documentation (verified 2026-12-11), `newrelic profiles add --apiKey ...` stores named profiles in `~/.newrelic/newrelic-cli.json`, and each profile's `apiKey` field holds the user API key in plaintext JSON. No existing target reached this file. The key is caught by the existing `new_relic_user_api_key` pattern (the `NRAK-` prefixed form). Fixtures plant a dummy key in a fixture .newrelic/newrelic-cli.json; the mutation check confirms the new (`newrelic-cli.json`, `new_relic_user_api_key`) expected pair and the `--only newrelic` check fail when the target wiring is broken. No local .newrelic directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Pachyderm pachctl (pachyderm). Per the Pachyderm configuration specification and the pachctl config package (verified 2026-12-11), pachctl stores its config at `~/.pachyderm/config.json` (v1 layout: extensionless `~/.pachyderm/config`) in JSON format, and each context's `session_token` field holds the secret session token in plaintext. No existing target reached these files. The token has no documented prefix, so a new `pachyderm_session_token` pattern is anchored to the `session_token` key of the config shape. Fixtures plant a dummy token in a fixture .pachyderm/config.json; the mutation check confirms the new (`config.json`, `pachyderm_session_token`) expected pair and the `--only pachyderm` check fail when the target wiring is broken. No local .pachyderm directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Cloud Foundry cf CLI (cloudfoundry). Per the cf CLI's configv3 documentation (code.cloudfoundry.org/cli util/configv3, verified 2026-12-11), the CLI reads its config from `$HOME/.cf/config.json` by default, and the Tanzu cf CLI getting-started guide states that after login the CLI saves a config.json containing the access token; the file holds the JWT `AccessToken` and the opaque `RefreshToken` in plaintext JSON. No existing target reached this file. The refresh token has no documented prefix, so a new `cloudfoundry_refresh_token` pattern is anchored to the `RefreshToken` key of the config shape; the access token is caught by the existing `jwt` pattern. Fixtures plant dummy tokens in a fixture .cf/config.json; the mutation check confirms the new (`config.json`, `cloudfoundry_refresh_token`) expected pair and the `--only cloudfoundry` check fail when the target wiring is broken. No local .cf directory existed on kohaku-01, so the fixture layout is documentation-based.

- Extended scan target: Terraform CLI (terraform). In addition to `$HOME/.terraform.d/credentials.tfrc.json`, the target now also scans `$HOME/.terraformrc`. Per HashiCorp's CLI Configuration documentation (developer.hashicorp.com/terraform/cli/config/config-file, verified 2026-12-11), Terraform expects API tokens in `credentials` blocks in CLI configuration files, and `~/.terraformrc` is the home-directory location on non-Windows systems; the previous target only reached the JSON credentials file, so a token written into a `credentials` block in `.terraformrc` was missed. The token is caught by the existing `hashicorp_tf_api_token` pattern. Fixtures plant a dummy token in a fixture .terraformrc; the mutation check confirms the new (`.terraformrc`, `hashicorp_tf_api_token`) expected pair and the `--only terraform` check fail when the target wiring is broken. No local .terraformrc existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: sbt (sbt). Per the sbt Reference Manual's Publishing page (scala-sbt.org/1.x/docs/Publishing.html, verified 2026-12-11), repository credentials are loaded from a properties file, conventionally `$HOME/.sbt/.credentials`, holding the realm, host, user and password keys in plaintext. No existing target reached this file. The stored password is caught by the existing `generic_assignment` pattern on the `password=` assignment. Fixtures plant a dummy password in a fixture .sbt/.credentials; the mutation check confirms the new (`.credentials`, `generic_assignment`) expected pair and the `--only sbt` check fail when the target wiring is broken. No local .sbt directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Transifex CLI (transifex). Per the Transifex CLI documentation (developers.transifex.com/docs/cli, verified 2026-12-11), the `tx` client stores its credentials in `$HOME/.transifexrc`: for token auth the file holds `token = <API token>`, and in the legacy username/password form the same token is stored as the `password` value for username `api`, both in plaintext. No existing target reached this file. The stored token is caught by the existing `generic_assignment` pattern on the token / password assignments. Fixtures plant a dummy token in a fixture .transifexrc; the mutation check confirms the new (`.transifexrc`, `generic_assignment`) expected pair and the `--only transifex` check fail when the target wiring is broken. No local .transifexrc existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Backblaze B2 CLI (b2). Per the B2 Command Line Tool documentation (PyPI b2 page and Backblaze CLI docs, verified 2026-12-11), `b2 account authorize` caches the account auth token and the application key in a local SQLite database file, by default `$HOME/.b2_account_info` (the XDG variant lives at `$XDG_CONFIG_HOME/b2/account_info`). No existing target reached either file. The application key has no documented fixed prefix, so it is caught by a new `b2_application_key` pattern anchored on the `applicationKey` field name. Fixtures plant a dummy key in a fixture .b2_account_info; the mutation check confirms the new (`.b2_account_info`, `b2_application_key`) expected pair and the `--only b2` check fail when the target wiring is broken. No local .b2_account_info existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: IBM Cloud CLI (ibmcloud). Per the IBM Cloud CLI SDK core_config package (github.com/IBM-Cloud/ibm-cloud-cli-sdk, verified 2026-12-11), `ibmcloud login` caches the IAM access token and the longer-lived IAM refresh token in the CLI's core config file `$HOME/.bluemix/config.json` (the BXConfigData fields IAMToken / IAMRefreshToken) in plaintext JSON. No existing target reached that file. The IAM access token is a JWT, so it is caught by the existing `jwt` pattern. Fixtures plant a dummy JWT in a fixture .bluemix/config.json; the mutation check confirms the new (`config.json`, `jwt`) expected pair and the `--only ibmcloud` check fail when the target wiring is broken. No local .bluemix directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Pinecone CLI (pinecone). Per the Pinecone CLI authentication documentation (official Pinecone docs, verified 2026-12-11), auth data is stored under `$HOME/.config/pinecone/` and `secrets.yaml` holds the OAuth token, service account credentials, API keys and managed keys. No existing target reached that file. API keys stored there are caught by the existing `pinecone_api_key` pattern, which already names the `pcsk_` format. Fixtures plant a dummy API key in a fixture secrets.yaml; the mutation check confirms the new (`secrets.yaml`, `pinecone_api_key`) expected pair and the `--only pinecone` check fail when the target wiring is broken. No local secrets.yaml existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Temporal CLI (temporal). Per the Temporal CLI env command reference (official Temporal documentation, verified 2026-12-11), named CLI environments are stored in `$HOME/.config/temporalio/temporal.yaml`, and `temporal env set --key api-key --value <key>` stores a Temporal Cloud API key there in plaintext YAML under the environment's `api-key` property. No existing target reached that file. Temporal API keys have no documented fixed prefix or length, so the key is caught by the new `temporal_api_key` pattern anchored on the `api-key` property. Fixtures plant a dummy API key in a fixture temporal.yaml; the mutation check confirms the new (`temporal.yaml`, `temporal_api_key`) expected pair and the `--only temporal` check fail when the target wiring is broken. No local temporal.yaml existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: OVHcloud client config (ovh). Per the official python-ovh documentation (PyPI page, verified 2026-12-11), the OVHcloud API wrappers successively look for a configuration file in the current directory, at `~/.ovh.conf`, and at `/etc/ovh.conf`, and each endpoint section of that INI file stores the `application_key`, `application_secret` and `consumer_key` (or OAuth2 `client_id` / `client_secret`) in plaintext; the docs warn the file contains confidential information and must be kept out of version control. No existing target reached the home-directory copy. OVHcloud application secrets have no documented fixed prefix or length, so the secret is caught by the new `ovh_application_secret` pattern anchored on the `application_secret` INI key. Fixtures plant a dummy application secret in a fixture .ovh.conf; the mutation check confirms the new (`.ovh.conf`, `ovh_application_secret`) expected pair and the `--only ovh` check fail when the target wiring is broken. No local .ovh.conf existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Lacework CLI (lacework). Per the Lacework CLI documentation and the lwconfig package of lacework/go-sdk (verified 2026-12-11), `lacework configure` generates `~/.lacework.toml` in the home directory and each profile stores the account's `api_key` and `api_secret` in plaintext TOML. No existing target reached this file. Lacework API secrets have no fixed prefix, so the secret is caught by the new `lacework_api_secret` pattern anchored on the `api_secret =` TOML line. Fixtures plant a dummy API secret in a fixture .lacework.toml; the mutation check confirms the new (`.lacework.toml`, `lacework_api_secret`) expected pair and the `--only lacework` check fail when the target wiring is broken. No local Lacework config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Infracost CLI (infracost). Per Infracost's documentation and its official Docker Hub page (verified 2026-12-11), `infracost auth login` / `infracost register` save the API key in plaintext YAML under the top-level `api_key` key of `~/.config/infracost/credentials.yml`. No existing target reached this file. Infracost API keys are opaque, so the key is caught by the new `infracost_api_key` pattern anchored on the `api_key:` YAML line. Fixtures plant a dummy API key in a fixture credentials.yml; the mutation check confirms the new (`credentials.yml`, `infracost_api_key`) expected pair and the `--only infracost` check fail when the target wiring is broken. No local Infracost credentials existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Elastic Cloud Control ecctl (ecctl). Per Elastic's official ecctl documentation (Configuring page, verified 2026-12-11), ecctl reads a shared configuration file at `$HOME/.ecctl/config.<json|toml|yaml|hcl>`, and `ecctl init` writes `~/.ecctl/config.json` with the Elastic Cloud API key stored in plaintext under the `apikey` key (the same file can also hold a `pass` password). No existing target reached this file. Elastic Cloud API keys have no documented fixed prefix or length, so the key is caught by the new `elastic_cloud_api_key` pattern anchored on the `apikey` JSON key. Fixtures plant a dummy API key in a fixture ecctl config.json; the mutation check confirms the new (`config.json`, `elastic_cloud_api_key`) expected pair and the `--only ecctl` check fail when the target wiring is broken. No local ecctl config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: SourceHut hut CLI (hut). Per the hut man page (`doc/hut.1.scd` in the hut source, verified 2026-12-11), on startup hut looks for a file at `$XDG_CONFIG_HOME/hut/config`, which defaults to `~/.config/hut/config`, and each `instance` block stores the OAuth2 access token generated on meta.sr.ht in plaintext as `access-token "<token>"` (unless the `access-token-cmd` indirection is used instead). No existing target reached this file. SourceHut tokens have no documented fixed prefix or length, and `generic_assignment` cannot match the line because scfg separates the directive and the value with whitespace only (no `:` or `=`), so the token is caught by the new `sourcehut_access_token` pattern anchored on the `access-token` directive. Fixtures plant a dummy access token in a fixture hut config; the mutation check confirms the new (`config`, `sourcehut_access_token`) expected pair and the `--only hut` check fail when the target wiring is broken. No local hut config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Grafana grafanactl CLI (grafanactl). Per Grafana's official grafanactl documentation (verified 2026-12-11), grafanactl stores its configuration in a YAML file at `~/.config/grafanactl/config.yaml` on Linux (`$XDG_CONFIG_HOME/grafanactl/config.yaml` when set) and `~/Library/Application Support/grafanactl/config.yaml` on macOS, and `grafanactl config set contexts.<name>.grafana.token <token>` writes a Grafana service account token into that file in plaintext. No existing target reached either file. The token is caught by the existing `grafana_service_account_token` pattern (`glsa_` shape). Fixtures plant a dummy service account token in a fixture grafanactl config.yaml; the mutation check confirms the new (`config.yaml`, `grafana_service_account_token`) expected pair and the `--only grafanactl` check fail when the target wiring is broken. No local grafanactl config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Kubo / IPFS (ipfs). Per the kubo config package (pkg.go.dev/github.com/ipfs/kubo/config, verified 2026-12-11), the default repository root is `~/.ipfs` and its `config` file's `Identity` object stores `PrivKey`, the node's libp2p private key, as plaintext base64 JSON (the sibling `PeerID` is public and is not matched). No existing target reached this file, and `generic_assignment` cannot match the value because bare `key` is not one of its secret-name components, so the key is caught by the new `ipfs_privkey` pattern anchored on the `PrivKey` JSON key. Fixtures plant a dummy private key in a fixture .ipfs/config; the mutation check confirms the new (`config`, `ipfs_privkey`) expected pair and the `--only ipfs` check fail when the target wiring is broken. No local .ipfs directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Stellar CLI (stellar). Per the Stellar Developer Docs (CLI quickstart / architecture pages, verified 2026-12-11), the Stellar CLI stores each identity as a TOML file under `~/.config/stellar/identity/<NAME>.toml`, and without `--secure-store` the secret key is written in unencrypted plaintext under the `secret_key` key; the docs state `~/.config/stellar/` should be treated as sensitive storage. No existing target reached these files and no existing pattern named the bare StrKey form. The secret key is caught by the new `stellar_secret_key` pattern (`S` plus 55 base32 characters); the `G...` public key in the same file does not match. Fixtures plant a dummy secret key in a fixture alice.toml; the mutation check confirms the new (`alice.toml`, `stellar_secret_key`) expected pair and the `--only stellar` check fail when the target wiring is broken. No local .config/stellar directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Render CLI (render). The Render CLI stores its local configuration in `~/.render/cli.yaml`; `render login` writes the generated CLI token into that file in plaintext YAML under the `token` key (Render CLI docs, verified 2026-12-11). No existing target reached this file, and neither the existing `render_api_key` pattern (the `cli_` infix breaks its alphanumeric body) nor `generic_assignment` (underscores are excluded from values) can match the `rnd_cli_...` form. The token is caught by the new `render_cli_token` pattern. Fixtures plant a dummy token in a fixture cli.yaml; the mutation check confirms the new (`cli.yaml`, `render_cli_token`) expected pair and the `--only render` check fail when the target wiring is broken. No local .render directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Rancher CLI (rancher). The Rancher CLI stores its state in `~/.rancher/cli2.json`; after `rancher login`, each entry of the file's `Servers` map holds the API token split into `accessKey` (the `token-...` part) and `secretKey` (the private part), both in plaintext JSON (rancher/cli README and config package, verified 2026-12-11). No existing target reached this file. The pair is caught by the new `rancher_access_key` / `rancher_secret_key` patterns, anchored on the JSON keys. Fixtures plant dummy keys in a fixture cli2.json; the mutation check confirms the new (`cli2.json`, `rancher_access_key`) / (`cli2.json`, `rancher_secret_key`) expected pairs and the `--only rancher` check fail when the target wiring is broken. No local .rancher directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Concourse fly CLI (concourse). The Concourse fly CLI saves the result of `fly login` in `~/.flyrc`: under `targets:`, each named target holds its API URL, team and a `token` mapping whose `value` is the Bearer token written in plaintext YAML (the flyrc layout is implemented in concourse/fly's rc package and described in Concourse tutorials, verified 2026-12-11). No existing target reached this file. The token value is a JWT, caught by the existing `jwt` pattern. Fixtures plant a dummy JWT in a fixture .flyrc; the mutation check confirms the new (`.flyrc`, `jwt`) expected pair and the `--only concourse` check fail when the target wiring is broken. No local .flyrc existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Travis CI CLI (travis-ci). The Travis CI CLI stores its login state in `~/.travis/config.yml`: under `endpoints:`, each API endpoint URL (`https://api.travis-ci.com/` or `https://api.travis-ci.org/`) maps to an `access_token` written in plaintext YAML by `travis login` (structure documented by the ropenscilabs travis package docs, which mirror the CLI's own file, verified 2026-12-11). No existing target reached this file. Travis tokens are exactly 22 alphanumeric characters with no prefix, and the existing `travisci_access_token` pattern requires a `travis` identifier on the same line as the assignment, which the config file's shape never has, so the token is caught by the new `travis_config_access_token` pattern anchored on the endpoint-URL line followed by the `access_token` line. Fixtures plant a dummy token in a fixture .travis/config.yml; the mutation check confirms the new (`config.yml`, `travis_config_access_token`) expected pair and the `--only travis-ci` check fail when the target wiring is broken. No local ~/.travis existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Buildkite CLI (buildkite). Per Buildkite's official CLI configuration documentation (verified 2026-12-11), the user configuration is stored in `$XDG_CONFIG_HOME/bk.yaml`, or `~/.config/bk.yaml` on Linux and macOS when XDG_CONFIG_HOME is unset (Windows: `%AppData%\Buildkite CLI\bk.yaml`). The legacy `bk configure` flow wrote each organization's API token into that file in plaintext YAML under `organizations.<slug>.api_token`; current versions no longer write tokens there but still read legacy plaintext tokens from it, so a token left in the file remains live. No existing target reached these files. The token is caught by the existing `buildkite_api_token` pattern (the `bkua_` prefix form). Fixtures plant a dummy token in a fixture bk.yaml; the mutation check confirms the new (`bk.yaml`, `buildkite_api_token`) expected pair and the `--only buildkite` check fail when the target wiring is broken. No local bk.yaml existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Gitea tea CLI (tea). Per the tea CLI's config documentation and config package (verified 2026-12-11), `tea login add` stores each login -- instance URL, user and access token -- in plaintext YAML in `~/.config/tea/config.yml` on Linux (macOS: `~/Library/Application Support/tea/config.yml`), with the token under a `token` key. No existing target reached these files. The token is caught by the new `gitea_tea_token` pattern, anchored on the `token:` key and requiring a classic-format 40-character lowercase hexadecimal Gitea token. Fixtures plant a dummy token in a fixture tea config.yml; the mutation check confirms the new (`config.yml`, `gitea_tea_token`) expected pair and the `--only tea` check fail when the target wiring is broken. No local tea config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Datadog dogshell (datadog). Per Datadog's official dogshell documentation (verified 2026-12-11), dogshell uses a configuration file called `.dogrc` in the home directory to store the API key, the application key and the Datadog site in plaintext INI form. No existing target reached this file. The keys are caught by the new `datadog_api_key` pattern, anchored on the `apikey` / `appkey` keys and requiring a 32-character hexadecimal value. Fixtures plant dummy keys in a fixture .dogrc; the mutation check confirms the new (`.dogrc`, `datadog_api_key`) expected pair and the `--only datadog` check fail when the target wiring is broken. No local .dogrc existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Convex CLI (convex). Per Convex's official documentation (verified 2026-12-11), logging in with the Convex CLI stores a user token at `~/.convex/config.json`, used automatically for all CLI use, and named account credentials are stored locally under `~/.convex/accounts/`. No existing target reached these files. The token is caught by the new `convex_access_token` pattern, anchored on the `accessToken` key because Convex user tokens have no documented fixed prefix or length. Fixtures plant a dummy token in a fixture .convex/config.json; the mutation check confirms the new (`config.json`, `convex_access_token`) expected pair and the `--only convex` check fail when the target wiring is broken. No local Convex config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Appwrite CLI (appwrite). Per Appwrite's own documentation and blog (verified 2026-12-11), the Appwrite CLI stores its global preferences in `~/.appwrite/prefs.json`; `appwrite login` writes the session cookie there (CVE-2023-50974 records the login credentials were stored in this file in plaintext) and `appwrite client --key` saves a server API key there. No existing target reached this file. The cookie is caught by the new `appwrite_session_cookie` pattern, anchored on the `cookie` key because Appwrite session cookies have no documented fixed prefix or length, and saved API keys by the new `appwrite_api_key` pattern (`standard_` prefix). Fixtures plant a dummy cookie and API key in a fixture .appwrite/prefs.json; the mutation check confirms the new (`prefs.json`, `appwrite_session_cookie`) and (`prefs.json`, `appwrite_api_key`) expected pairs and the `--only appwrite` check fail when the target wiring is broken. No local Appwrite prefs existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Sanity CLI (sanity). Per Sanity's official CLI authentication documentation (verified 2026-12-11), the Sanity CLI stores its session token in a single JSON file at `~/.config/sanity/config.json` on every platform, and `sanity login` writes the token there under the `authToken` key in plaintext JSON (robot tokens use the same field). No existing target reached this file. The token is caught by the new `sanity_auth_token` pattern, anchored on the `authToken` key because Sanity tokens have no documented fixed prefix or length. Fixtures plant a dummy token in a fixture .config/sanity/config.json; the mutation check confirms the new (`config.json`, `sanity_auth_token`) expected pair and the `--only sanity` check fail when the target wiring is broken. No local Sanity config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: dbt (dbt). Per dbt's official profiles.yml documentation (verified 2026-12-11), dbt Core / Fusion read connection credentials from a profiles.yml file and `~/.dbt/` is the recommended location shared across all projects; the file holds data platform connection details in plaintext YAML, including fields such as account, username and password. No existing target reached this file. Credentials are caught by the existing `generic_assignment` pattern on the password / token lines. Fixtures plant a dummy password in a fixture .dbt/profiles.yml; the mutation check confirms the new (`profiles.yml`, `generic_assignment`) expected pair and the `--only dbt` check fail when the target wiring is broken. No local dbt profile existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Contentful CLI (contentful). Per Contentful's official CLI configuration documentation (verified 2026-12-11), the CLI stores config in `~/.contentfulrc.json` and `contentful login` saves the Content Management API token there in plaintext JSON under the `managementToken` key. No existing target reached this file. The token is caught by the existing `contentful_personal_access_token` pattern (CFPAT- form). Fixtures plant a dummy CFPAT token in a fixture .contentfulrc.json; the mutation check confirms the new (`.contentfulrc.json`, `contentful_personal_access_token`) expected pair and the `--only contentful` check fail when the target wiring is broken. No local Contentful config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Civo CLI (civo). Per the Civo CLI documentation and its config package (verified 2026-12-11), `civo apikey add` saves API keys in plaintext JSON in `~/.civo.json`, in an `apikeys` map of key-name to key. No existing target reached this file. The keys are caught by the new `civo_api_key` pattern, anchored on the enclosing `apikeys` object because the entry names are user-chosen. Fixtures plant a dummy key in a fixture .civo.json; the mutation check confirms the new (`.civo.json`, `civo_api_key`) expected pair and the `--only civo` check fail when the target wiring is broken. No local Civo config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Salesforce CLI (salesforce). Per Salesforce CLI documentation and the sfdx-core source (verified 2026-12-11), authorizing an org stores one JSON file per username under `~/.sfdx` (the newer sf CLI also uses `~/.sf`), holding the org's accessToken and refreshToken in plaintext JSON. No existing target reached these directories. The tokens are caught by the existing `generic_assignment` pattern. Fixtures plant a dummy token in a fixture .sfdx/salesforce.json; the mutation check confirms the new (`salesforce.json`, `generic_assignment`) expected pair and the `--only salesforce` check fail when the target wiring is broken. No local Salesforce CLI auth existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Okta CLI (okta). Per Okta's official developer documentation (Introducing the Okta CLI, verified 2026-12-11), `okta login` stores the Org URL and API Token in `~/.okta/okta.yaml`, and that file is what the CLI uses to perform operations on the org. No existing target reached this file. The API (SSWS) token is caught by the existing `generic_assignment` pattern on the bare `token` assignment. Fixtures plant a dummy token in a fixture .okta/okta.yaml; the mutation check confirms the new (`okta.yaml`, `generic_assignment`) expected pair and the `--only okta` check fail when the target wiring is broken. No local Okta CLI config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Fastly CLI (fastly). Per Fastly's official CLI documentation (Authenticate with the Fastly CLI page, verified 2026-12-11), `fastly auth login` stores a default API token in the CLI config file so subsequent commands authenticate automatically; the config file lives at `~/.config/fastly/config.toml` on Linux and `~/Library/Application Support/fastly/config.toml` on macOS. No existing target reached either file. The stored token is caught by the existing `generic_assignment` pattern on the `token` line. Fixtures plant a dummy token in a fixture .config/fastly/config.toml; the mutation check confirms the `--only fastly` check fails when the target wiring is broken (the expected (`config.toml`, `generic_assignment`) pair is shared with other targets and does not drop on its own). No local Fastly CLI config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Twilio CLI (twilio). Per Twilio's official CLI documentation (Configuration / Profiles pages, verified 2026-12-10), all Twilio CLI configurations are stored in `~/.twilio-cli/config.json`, and `twilio login` generates an API key and stores it in that configuration file associated with the profile; profiles created with an Auth Token hold that token there as well. No existing target reached this file. The API key SID is caught by the existing `twilio_api_key` pattern and the secret by the existing `generic_assignment` pattern. Fixtures plant a dummy API key SID and secret in a fixture .twilio-cli/config.json; the mutation check confirms the new (`config.json`, `twilio_api_key`) expected pair and the `--only twilio` check fail when the target wiring is broken. No local Twilio CLI config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Confluent CLI (confluent). Per Confluent's official CLI troubleshooting documentation (verified 2026-12-10), `confluent login --save` stores credentials in `$HOME/.confluent/config.json`, and Confluent's developer course material confirms created API keys and secrets are automatically saved in `~/.confluent/config.json` too; the per-context credentials entries hold each API secret in plaintext under a `secret` key. No existing target reached this file. Secrets are caught by the existing `generic_assignment` pattern on the `secret` line. Fixtures plant a dummy API secret in a fixture .confluent/config.json; the mutation check confirms the `--only confluent` check fails when the target wiring is broken (the expected (`config.json`, `generic_assignment`) pair is shared with other targets and does not drop on its own). No local Confluent CLI config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: balena CLI (balena). The balena CLI saves the login JWT session token in plaintext to `~/.balena/token` (balena CLI documentation / masterclass, verified 2026-12-10). The file holds the bare token with no key name, so it is caught by the existing `jwt` pattern. No existing target reached this file. Fixtures plant a dummy JWT in a fixture balena token file; the mutation check confirms the new (`token`, `jwt`) pair and the `--only balena` check fail when the target wiring is broken. No local balena CLI token existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Aiven CLI (aiven). The Aiven CLI (avn, aiven-client) writes the login access token from `avn user login` in plaintext JSON to `~/.config/aiven/aiven-credentials.json` under the `auth_token` key (aiven-client documentation on PyPI, verified 2026-12-10). No existing target reached this file. Secrets are caught by the existing `generic_assignment` pattern on the `auth_token` line. Fixtures plant a dummy token in a fixture aiven-credentials.json; the mutation check confirms the new (`aiven-credentials.json`, `generic_assignment`) pair and the `--only aiven` check fail when the target wiring is broken. No local Aiven CLI credentials existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Expo / EAS CLI (expo). Expo CLI and EAS CLI share the `~/.expo` directory to store authentication sessions (Expo CLI source, src/api/user/UserSettings.ts, verified 2026-12-10); the session is kept in `state.json` under the `auth` key, whose `sessionSecret` field holds the login session secret in plaintext JSON (written with a plain JSON file writer, with no encryption layer). No existing target reached this file. Secrets are caught by the existing `generic_assignment` pattern on the `sessionSecret` line. Fixtures plant a dummy session secret in a fixture state.json; the mutation check confirms the new (`state.json`, `generic_assignment`) pair and the `--only expo` check fail when the target wiring is broken. No local Expo CLI session existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: JFrog CLI (jfrog). JFrog CLI (jf) stores its server configurations in `jfrog-cli.conf.v6` under the JFrog CLI home directory, which defaults to `~/.jfrog` (`JFROG_CLI_HOME_DIR` overrides it; JFrog CLI configuration reference documentation, verified 2026-12-10); the JSON file's server entries hold the access token in plaintext under the `accessToken` key unless `JFROG_CLI_ENCRYPTION_KEY` was set when the entry was added. No existing target reached this file. Tokens are caught by the existing `generic_assignment` pattern on the `accessToken` line. Fixtures plant a dummy access token in a fixture jfrog-cli.conf.v6; the mutation check confirms the new (`jfrog-cli.conf.v6`, `generic_assignment`) pair and the `--only jfrog` check fail when the target wiring is broken. No local JFrog CLI config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: WakaTime CLI (wakatime). wakatime-cli and the editor plugins read settings from `$WAKATIME_HOME/.wakatime.cfg`, which defaults to `~/.wakatime.cfg` (wakatime-cli USAGE documentation, verified 2026-12-10); its `[settings]` section holds the account API key in plaintext under the `api_key` key. No existing target reached this file. Keys are caught by the existing `wakatime_api_key` pattern (`waka_` prefix plus a UUID body). Fixtures plant a dummy API key in a fixture .wakatime.cfg; the mutation check confirms the new (`.wakatime.cfg`, `wakatime_api_key`) pair and the `--only wakatime` check fail when the target wiring is broken. No local WakaTime config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: CircleCI CLI (circleci). The legacy CircleCI CLI stores its settings, including the personal API token in plaintext under a `token:` key, in `~/.circleci/cli.yml` (CircleCI support documentation, verified 2026-12-10); the current CLI uses the XDG path `~/.config/circleci/config.yml`, which likewise holds the token in plaintext when secure (keyring) storage is unavailable or `--insecure-storage` is set (circleci-cli internal/config package documentation, verified 2026-12-10). No existing target reached either file. Tokens are caught by the existing `circleci_personal_api_token` pattern (CCIPAT_ shape). Fixtures plant a dummy personal API token in a fixture cli.yml; the mutation check confirms the new (`cli.yml`, `circleci_personal_api_token`) pair and the `--only circleci` check fail when the target wiring is broken. No local CircleCI config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Snyk CLI (snyk). After `snyk auth`, the Snyk CLI stores the account API token in plaintext in `~/.config/configstore/snyk.json` (under `$XDG_CONFIG_HOME/configstore` when set, defaulting to the same path), as the value of the file's sole `api` key (Snyk CLI documentation and setup guides, verified 2026-12-10). No existing target reached this file (the firebase target reaches only the sibling `firebase-tools.json`). The token is a bare UUID behind an `api` key with no `snyk` identifier in the content, so the existing `snyk_api_token` pattern cannot fire on it; a new `snyk_config_api_token` pattern anchored to the configstore shape captures it. Fixtures plant a dummy API token in a fixture snyk.json; the mutation check confirms the new (`snyk.json`, `snyk_config_api_token`) pair and the `--only snyk` check fail when the target wiring is broken. No local `snyk.json` existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: hub CLI (hub-cli). Per the hub(1) manual (verified 2026-12-10), hub prompts for GitHub credentials the first time it needs API access and saves the exchanged OAuth token in `~/.config/hub` (or `$XDG_CONFIG_HOME/hub`, defaulting to the same path); the YAML file holds an `oauth_token` entry per host in plaintext. No existing target reached this file (the gh-cli target reaches only `~/.config/gh/hosts.yml`). The token is caught by the existing `github_token_other` pattern. Fixtures plant a dummy OAuth token in a fixture hub file; the mutation check confirms the new (`hub`, `github_token_other`) pair and the `--only hub-cli` check fail when the target wiring is broken. No local `~/.config/hub` existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Subversion (subversion). Per the Subversion book's Client Credentials Caching section (verified 2026-12-10), the client caches authentication credentials on disk under `~/.subversion/auth/` on Unix-like systems and `%APPDATA%/Subversion/auth/` on Windows. Basic-auth credentials cached by the simple provider live in files under the `svn.simple` subdirectory; when no OS keyring / encrypted store is used, each file holds the password in plaintext in Subversion's hash dump format (a `password` key line, a `V <len>` line, then the password). No existing target reached the `~/.subversion` tree. The password value line is caught by the new `svn_simple_password` pattern. Fixtures plant a dummy password in a fixture svn.simple file; the mutation check confirms the new (`deadbeefcafebabe0123456789abcdef`, `svn_simple_password`) pair and the `--only subversion` check fail when the target wiring is broken. No local `~/.subversion` existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Mercurial (mercurial). Per Mercurial's official hgrc(5) documentation (verified 2026-12-10), the per-user configuration files are `~/.hgrc` on Unix and `${XDG_CONFIG_HOME:-$HOME/.config}/hg/hgrc`, and the `[auth]` section stores HTTP authentication credentials as `<name>.password` entries in plaintext. No existing target reached either file. The password entry is caught by the existing `generic_assignment` pattern on the `password` component. Fixtures plant a dummy password in both fixture hgrc files; the mutation check confirms the new (`hgrc`, `generic_assignment`) pair and the `--only mercurial` check fail when the target wiring is broken. No local `.hgrc` existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Boto (boto). Per Google Cloud's official boto configuration file documentation (verified 2026-12-10), the boto config file used by gsutil and boto (the Amazon S3 SDK for Python) lives by default at `~/.boto`, and its `[Credentials]` section holds `aws_access_key_id` / `aws_secret_access_key` and `gs_access_key_id` / `gs_secret_access_key` pairs plus a `gs_oauth2_refresh_token`, all in plaintext. The AWS target reaches only `~/.aws`, so no existing target reached this file. The secret access keys are caught by the existing `generic_assignment` pattern. Fixtures plant a dummy secret access key in a fixture `.boto`; the mutation check confirms the new (`.boto`, `generic_assignment`) pair and the `--only boto` check fail when the target wiring is broken. No local `.boto` existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Poetry (poetry). Per Poetry's official configuration and repositories documentation (verified 2026-12-10), Poetry's config directory on Unix follows the XDG spec and defaults to `~/.config/pypoetry`; repository credentials set with `poetry config http-basic.<name>` are stored in the system keyring when available but fall back to plaintext in `auth.toml` in that directory, and disabling the keyring forces the plaintext file. No existing target reached this file. Password entries are caught by the existing `generic_assignment` pattern. Fixtures plant a dummy password in a fixture auth.toml; the mutation check confirms the new (`auth.toml`, `generic_assignment`) pair and the `--only poetry` check fail when the target wiring is broken. No local auth.toml existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Gradle (gradle). Per Gradle's official directory and build-environment documentation (verified 2026-12-10), the Gradle User Home defaults to `~/.gradle` and holds a global `gradle.properties` file with global configuration properties; publishing and repository credentials are commonly kept in that user-home file as plain-text properties precisely because it sits outside any project checkout. No existing target reached this file. Credential properties are caught by the existing `generic_assignment` pattern. Fixtures plant a dummy password property in a fixture gradle.properties; the mutation check confirms the new (`gradle.properties`, `generic_assignment`) pair and the `--only gradle` check fail when the target wiring is broken. No local gradle.properties existed on kohaku-01 (the .gradle directory held only caches), so the fixture layout is documentation-based.

- New scan target: Apache Maven (maven). Per Apache Maven's settings reference (verified 2026-12-10), a user's settings live at `~/.m2/settings.xml`, its `<servers>` entries hold the username/password pair used to authenticate to a server, and the password/passphrase elements must for now be set plain-text in `settings.xml` (the optional encrypted form is wrapped in braces and is excluded by the pattern). No existing target reached this file. The password element carries no assignment separator, so a new `maven_settings_password` pattern captures it. Fixtures plant a dummy password in a fixture settings.xml; the mutation check confirms the new (`settings.xml`, `maven_settings_password`) pair and the `--only maven` check fail when the target wiring is broken. No local .m2 directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Git credential store (git-credentials). Per Git's official git-credential-store documentation (verified 2026-12-10), the store helper saves passwords unencrypted on disk, protected only by filesystem permissions, in `~/.git-credentials` and `$XDG_CONFIG_HOME/git/credentials` (normally `~/.config/git/credentials`); the file is stored in plaintext, one credential per line as a URL of the form `https://user:password@example.com`. No existing target reached either file. The password is the URL userinfo segment, caught by the new `git_credentials_password` pattern. Fixtures plant a dummy password in both fixture files; the mutation check confirms the new (`.git-credentials`, `git_credentials_password`) pair and the `--only git-credentials` check fail when the target wiring is broken. No local .git-credentials existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: PostgreSQL connection service file (`pgservice`). Per PostgreSQL's official libpq documentation (verified 2026-12-13), the per-user connection service file defaults to `~/.pg_service.conf` (on Windows `%APPDATA%\\postgresql\\.pg_service.conf`) and holds named services as `[section]` blocks of `keyword=value` lines using libpq connection keywords; `password` is one of those keywords, so a service section can store a connection password in plaintext there even though the documentation recommends `.pgpass` instead. The existing `pgpass` target reads `~/.pgpass` only, so no existing target reached `~/.pg_service.conf`. A new `pgservice_password` pattern is anchored on the `password=` shape and guarded to the `.pg_service.conf` path only; a pre-implementation probe confirmed the existing `generic_assignment`, `gftp_password` and `profanity_password` patterns also fire on such lines, so the mutation expectation is honestly recorded as four pairs. Fixtures plant a dummy password in a fixture .pg_service.conf; the mutation check confirms the new (`.pg_service.conf`, `pgservice_password`) expected pair and the `--only pgservice` check fail when the target wiring is broken. No local .pg_service.conf existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: PostgreSQL pgpass (pgpass). Per PostgreSQL's official libpq documentation (verified 2026-12-10), the file `.pgpass` in a user's home directory holds connection passwords in plaintext, one per line, in the format `hostname:port:database:username:password` (on Windows the same file is `%APPDATA%\postgresql\pgpass.conf`), and psql / pg_dump / every libpq-based client reads it whenever a password is required. No existing target reached a loose home-root `.pgpass` file, and the password carries no prefix or assignment separator, so a new `pgpass_password` pattern captures the fifth colon field of each line. Fixtures plant a dummy password in a fixture .pgpass; the mutation check confirms the `--only pgpass` check fails when the target wiring is broken. No local .pgpass existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: MySQL client (mysql). Per MySQL's official documentation (verified 2026-12-10), MySQL client programs read user-specific options from `~/.my.cnf` on Unix, and the password-security guidelines show the password stored in plaintext in the `[client]` section of that file, protected only by the file's access mode (the encrypted `.mylogin.cnf` login path file is intentionally not a target). No existing target reached the loose home-root `.my.cnf` file. The `password` line is caught by the existing `generic_assignment` pattern. Fixtures plant a dummy password in a fixture .my.cnf; the mutation check confirms the new (`.my.cnf`, `generic_assignment`) pair and the `--only mysql` check fail when the target wiring is broken. No local .my.cnf existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: MongoDB Atlas CLI (atlascli). Per MongoDB's official Atlas CLI documentation (verified 2026-12-10), profiles are stored in a `config.toml` file saved under `$XDG_CONFIG_HOME/atlascli`, which defaults to `~/.config/atlascli/config.toml`, and a profile's `public_api_key` / `private_api_key` entries hold the Atlas API key pair (the MongoDB CLI documentation notes the configuration file stores API keys in plaintext). No existing target reached this file. The `private_api_key` line is caught by the existing `generic_assignment` pattern. Fixtures plant a dummy private key in a fixture config.toml; the mutation check confirms the `--only atlascli` check fails when the target wiring is broken (the expected (`config.toml`, `generic_assignment`) pair is shared with other targets and does not drop on its own). No local Atlas CLI config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: MinIO Client (minio-mc). Per MinIO Client documentation and multiple S3 provider guides (verified 2026-12-10), `mc alias set` saves its configuration to `~/.mc/config.json` by default, a JSON file whose per-alias `accessKey` and `secretKey` entries hold the S3 access key pair in plaintext. No existing target reached this file (the AWS CLI target covers only ~/.aws and the s3cmd target only ~/.s3cfg). The `accessKey` value is caught by the existing `aws_access_key_id` pattern. Fixtures plant a dummy access key in a fixture config.json; the mutation check confirms the new (`config.json`, `aws_access_key_id`) expected pair and the `--only minio-mc` check fail when the target wiring is broken. No local mc config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: s3cmd (s3cmd). Per s3cmd's documentation and multiple S3 provider guides (verified 2026-12-10), `s3cmd --configure` saves its configuration to `~/.s3cfg` by default, an INI file whose `access_key` and `secret_key` entries hold the S3 access key pair in plaintext. No existing target reached this file (the AWS CLI target covers only ~/.aws). The access key is caught by the existing `aws_access_key_id` pattern and the `secret_key` line by `generic_assignment`. Fixtures plant dummy values in a fixture .s3cfg; the mutation check confirms the new (`.s3cfg`, `aws_access_key_id`) and (`.s3cfg`, `generic_assignment`) expected pairs and the `--only s3cmd` check fail when the target wiring is broken. No local s3cmd config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Prefect (prefect). Per Prefect's official settings documentation (verified 2026-12-10), profiles are stored in a TOML file at `~/.prefect/profiles.toml` by default, and a profile's `PREFECT_API_KEY` entry holds the Prefect Cloud API key in plaintext. No existing target reached this file (the `prefect_api_key` pattern only fired on keys pasted into agent transcripts). The key is caught by the existing `prefect_api_key` pattern (the `PREFECT_API_KEY` line also matches `generic_assignment`). Fixtures plant a dummy Prefect API key in a fixture .prefect/profiles.toml; the mutation check confirms the new (`profiles.toml`, `prefect_api_key`) expected pair and the `--only prefect` check fail when the target wiring is broken. No local Prefect config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Argo CD CLI (argocd). Per Argo CD's official CLI documentation (verified 2026-12-10), the `--config` flag defaults to `~/.config/argocd/config`, and `argocd login` writes the session JWT there in plaintext YAML as the `auth-token` field of the server / user entries (the legacy `~/.argocd/config` location is used when that directory already exists). No existing target reached either file. The token is caught by the existing `jwt` pattern (the auth-token line also matches `generic_assignment`). Fixtures plant a dummy JWT in a fixture .config/argocd/config; the mutation check confirms the `--only argocd` check fails when the target wiring is broken (the (`config`, `jwt`) expected pair is new, while (`config`, `generic_assignment`) is shared with other fixtures). No local Argo CD config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Helm (helm). Per Helm's official CLI documentation (verified 2026-12-10), the `--registry-config` flag defaults to `~/.config/helm/registry/config.json`, and `helm registry login` stores OCI registry credentials in that file in the same `auths` map format as the Docker client config: each entry holds a base64-encoded `user:password` string in the `auth` field (base64 is reversible encoding, not encryption). No existing target reached this file (the docker target covers only ~/.docker/config.json and the podman target only ~/.config/containers/auth.json), and the value is caught by the existing `docker_registry_auth` pattern. Fixtures plant a dummy value in a fixture .config/helm/registry/config.json; the mutation check confirms the `--only helm` check fails when the target wiring is broken (the (`config.json`, `docker_registry_auth`) expected pair is shared with the Docker fixture, so detection is pinned by the `--only helm` check). No local Helm config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Podman (podman). Per containers-auth.json(5) (verified 2026-12-10), `podman login` (also buildah / skopeo) manages registry credentials in an auth.json file; alongside the ephemeral ${XDG_RUNTIME_DIR} primary file, the persistent search path includes ${XDG_CONFIG_HOME}/containers/auth.json (usually ~/.config/containers/auth.json), which is also the default primary file on Windows/macOS. Each entry stores a base64-encoded `user:password` string in the `auth` field of the `auths` map (base64 is reversible encoding, not encryption). No existing target reached this file (the docker target covers only ~/.docker/config.json), and the value is caught by the existing `docker_registry_auth` pattern. Fixtures plant a dummy value in a fixture .config/containers/auth.json; the mutation check confirms the new (`auth.json`, `docker_registry_auth`) expected pair and the `--only podman` check fail when the target wiring is broken. No local containers auth file existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Docker (docker). Per Docker's official `docker login` documentation (verified 2026-12-10), when no credential store / helper is configured, registry credentials are stored in `$HOME/.docker/config.json` in the `auths` map as base64-encoded `user:password` (base64 is reversible encoding, not encryption), and an `identitytoken` can sit in the same file in plaintext. No existing target reached this file, and the field name `auth` alone was not covered by `generic_assignment`, so a new `docker_registry_auth` pattern names that field; an identitytoken value is caught by `generic_assignment`. Fixtures plant dummy values in a fixture .docker/config.json; the mutation check confirms the new (`config.json`, `docker_registry_auth`) and (`config.json`, `generic_assignment`) expected pairs and the `--only docker` check fail when the target wiring is broken. No local .docker config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: rclone (rclone). Per rclone's official documentation (verified 2026-12-10), every remote is defined in the single config file `~/.config/rclone/rclone.conf`, which holds each remote's credentials: OAuth remotes store their access / refresh token JSON inline as `token = {...}`, backends keep a `client_secret = ...`, and password options are only obscured (a reversible obfuscation, not encryption). No existing target reached this file. The OAuth access token is caught by the existing `google_oauth_access_token` pattern and the client_secret line by `generic_assignment`. Fixtures plant dummy values in a fixture rclone.conf; the mutation check confirms the new (`rclone.conf`, `generic_assignment`) and (`rclone.conf`, `google_oauth_access_token`) expected pairs and the `--only rclone` check fail when the target wiring is broken. No local rclone config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Snowflake (snowflake). Per Snowflake's official documentation for Snowflake CLI / the Python connector (verified 2026-12-10), named connections live in `~/.snowflake/connections.toml` (and, for Snowflake CLI, in the [connections] section of `~/.snowflake/config.toml`) and a connection may hold its account password there in plaintext as `password = ...` (Snowflake recommends environment variables instead, but the file form is documented and widely used). No existing target reached either file. The password has no prefix of its own, so it is caught by the existing `generic_assignment` pattern on the `password =` line. Fixtures plant a dummy password in a fixture .snowflake/connections.toml; the mutation check confirms the new (`connections.toml`, `generic_assignment`) expected pair and the `--only snowflake` check fail when the target wiring is broken. No local .snowflake existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: InfluxDB CLI (influxdb). Per InfluxDB's official CLI documentation (influx config / influx config create, verified 2026-12-10), connection configurations are stored by default in `~/.influxdbv2/configs` and each profile holds its API token there in plaintext as `token = ...` (the username/password flow likewise stores its session cookie unencrypted in the same file). No existing target reached this file. The token has no prefix of its own, so it is caught by the existing `generic_assignment` pattern on the `token =` line. Fixtures plant a dummy token in a fixture .influxdbv2/configs; the mutation check confirms the new (`configs`, `generic_assignment`) expected pair and the `--only influxdb` check fail when the target wiring is broken. No local .influxdbv2 existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Databricks CLI (databricks). Per Databricks' official CLI authentication documentation (verified 2026-12-10), configuration profiles live in `~/.databrickscfg` and the legacy `databricks configure --token` flow stores the personal access token there in plaintext INI as `token = <personal-access-token>` under a profile (the current CLI also documents a plaintext auth_storage fallback for the same file). No existing target reached this file. The token is caught by the existing `databricks_token` pattern (dapi shape). Fixtures plant a dummy token in a fixture .databrickscfg; the mutation check confirms the new (`.databrickscfg`, `databricks_token`) expected pair and the `--only databricks` check fail when the target wiring is broken. No local .databrickscfg existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Firebase CLI (firebase). The Firebase CLI (firebase-tools) stores its login session via configstore in `~/.config/configstore/firebase-tools.json`, whose `user.tokens` record holds the Google OAuth access token (ya29. shape) and refresh token from `firebase login` in plaintext JSON (Firebase CLI documentation / firebase-talk, verified 2026-12-10). No existing target reached this file. The access token is caught by the existing `google_oauth_access_token` pattern. Fixtures plant a dummy access token in a fixture firebase-tools.json; the mutation check confirms the new (`firebase-tools.json`, `google_oauth_access_token`) expected pair and the `--only firebase` check fail when the target wiring is broken. No local firebase-tools config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Turso CLI (turso). The Turso CLI persists the platform JWT from `turso auth login` in plaintext JSON in a settings.json file: `~/.config/turso/settings.json` on Linux ($XDG_CONFIG_HOME when set) and `~/Library/Application Support/turso/settings.json` on macOS (turso-cli README / internal settings, verified 2026-12-10; GitHub security advisory GHSA-57f6-pvx8-hwj6 confirms the same file and plaintext JWT). No existing target reached either file. The token is caught by the existing `jwt` pattern. Fixtures plant a dummy JWT in fixture settings.json files at both locations; the mutation check confirms the new (`settings.json`, `jwt`) expected pair and the `--only turso` check fail when the target wiring is broken. No local turso config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: PlanetScale CLI (pscale). Per the PlanetScale CLI's configuration internals (internal/config, verified 2026-12-10), `pscale auth login` stores the access token in the system keyring when one is available and falls back to a plain file at `~/.config/planetscale/access-token` (mode 0600) holding the raw token string when no keyring backend is available. No existing target reached this file. The token is caught by the existing `planetscale_token` pattern. Fixtures plant a dummy token in a fixture access-token file; the mutation check confirms the new (`access-token`, `planetscale_token`) expected pair and the `--only pscale` check fail when the target wiring is broken. No local pscale config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Doppler (doppler). Per Doppler's official troubleshooting documentation, the CLI's global configuration lives at `~/.doppler/.doppler.yaml` and the token for each scope sits in that file under `scoped:`; when no OS keyring is available, `doppler login` and `doppler configure set token` store the CLI / service token there in plaintext as a fallback. No existing target reached this file. The token is caught by the existing `doppler_token` pattern. Fixtures plant a dummy token in a fixture .doppler.yaml; the mutation check confirms the new (`.doppler.yaml`, `doppler_token`) expected pair and the `--only doppler` check fail when the target wiring is broken. No local Doppler config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: ngrok (ngrok). Per ngrok's official agent configuration documentation, the agent's default config file is `~/.config/ngrok/ngrok.yml` on Linux (`~/Library/Application Support/ngrok/ngrok.yml` on macOS), and `ngrok config add-authtoken` writes the account authtoken into that file in plaintext; the deprecated v2 agent used `~/.ngrok2/ngrok.yml`. No existing target reached these files. The authtoken is caught by the existing `ngrok_authtoken` pattern. Fixtures plant a dummy authtoken in a fixture ngrok.yml; the mutation check confirms the new (`ngrok.yml`, `ngrok_authtoken`) expected pair and the `--only ngrok` check fail when the target wiring is broken. No local ngrok config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: GitHub CLI (gh-cli). gh keeps its configuration in `~/.config/gh` (GH_CONFIG_DIR can override it) and, per the gh manual, falls back to storing the OAuth token in plaintext as `oauth_token:` in `hosts.yml` when no OS keyring is available, as on headless servers and in containers. No existing target reached this file. The token is caught by the existing `github_token_other` pattern (gho_ prefix). Fixtures plant a dummy OAuth token in a fixture hosts.yml; the mutation check confirms the new (`hosts.yml`, `github_token_other`) expected pair and the `--only gh-cli` check fail when the target wiring is broken. kohaku-01 itself uses this plaintext fallback, so the layout is measured on a real machine as well as documentation-based.

- New scan target: Composer (composer). Composer's official authentication documentation (getcomposer.org, verified 2026-12-10) states global credentials are stored in a global `auth.json` in the Composer home directory (`~/.config/composer` on Linux, `~/.composer` legacy), holding github-oauth / gitlab-token / http-basic / bearer credentials in plaintext JSON. No existing target reached either location as a Composer store. The github-oauth token is caught by the existing `github_token_classic` pattern. Fixtures plant a dummy GitHub token in a fixture auth.json; the mutation check confirms the `--only composer` check fails when the target wiring is broken. No local Composer config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Sentry CLI (sentry-cli). Sentry's official CLI configuration documentation (cli.sentry.dev/configuration, verified 2026-12-10) states the CLI reads `.sentryclirc` files in INI syntax with `~/.sentryclirc` as the global fallback, the `[auth] token` field there holds the auth token (mapped to SENTRY_AUTH_TOKEN), and `sentry-cli login` saves the token to `~/.sentryclirc`. No existing target reached this loose home-root file. The token is caught by the existing `sentry_auth_token` pattern. Fixtures plant a dummy user token in a fixture .sentryclirc; the mutation check confirms the new (`.sentryclirc`, `sentry_auth_token`) expected pair and the `--only sentry-cli` check fail when the target wiring is broken. No local Sentry CLI config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Stripe CLI (stripe-cli). Stripe's official CLI reference (verified 2026-12-10) states all configurations are stored in `~/.config/stripe/config.toml`, and `stripe login` / `stripe config --set live_mode_api_key|test_mode_api_key` store the account API key there in plaintext TOML under a profile table. No existing target reached this file. The key is caught by the existing `stripe_secret_key` pattern. Fixtures plant a dummy live key in a fixture config.toml; the mutation check confirms the new (`config.toml`, `stripe_secret_key`) expected pair and the `--only stripe-cli` check fail when the target wiring is broken. No local Stripe CLI config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: GitLab CLI (glab). glab's global configuration file is `~/.config/glab-cli/config.yml` (glab README Configuration section, verified 2026-12-10), and the glab auth login documentation states that when no OS keyring is available, or with `--insecure-storage`, or in CI, credentials are stored in that file as plaintext instead, as a `token:` value under `hosts.<hostname>`. No existing target reached this file. The token has no prefix of its own in that position, so it is caught by the `generic_assignment` pattern on the `token:` line. Fixtures plant a dummy token in a fixture config.yml; the mutation check confirms the `--only glab` check fails when the target wiring is broken (the (`config.yml`, `generic_assignment`) expected pair is shared with other config.yml fixtures, so it does not fall on its own). No local glab config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Cargo (cargo). The Cargo Book (doc.rust-lang.org, verified 2026-12-10) documents that `cargo login` saves the registry API token to `$CARGO_HOME/credentials.toml`, with CARGO_HOME defaulting to `~/.cargo`; the token sits in plaintext TOML as `token = "..."` under `[registry]`, and the older extensionless `credentials` file holds the same layout. No existing target reached either file. The token has no prefix of its own, so it is caught by the `generic_assignment` pattern on the `token =` line. Fixtures plant a dummy token in a fixture credentials.toml; the mutation check confirms the new (`credentials.toml`, `generic_assignment`) pair and the `--only cargo` check fail when the target wiring is broken. No local Cargo credentials existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: NuGet (nuget). Microsoft's NuGet documentation (learn.microsoft.com, verified 2026-12-10) places the user-level NuGet.Config at `~/.nuget/NuGet/NuGet.Config` (.NET CLI) and `~/.config/NuGet/NuGet.Config` (Mono tooling); its `packageSourceCredentials` section stores feed passwords under `ClearTextPassword` in plaintext, and encrypted passwords are only supported on Windows, so the clear-text form is the portable one on Linux and macOS. The `nuget_api_key` pattern already exists, but no existing target reached either config file. Fixtures plant a dummy key in a fixture NuGet.Config; the mutation check confirms the new (`NuGet.Config`, `nuget_api_key`) pair and the `--only nuget` check fail when the target wiring is broken. No local NuGet config existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: RubyGems (rubygems). The RubyGems Command Reference (guides.rubygems.org, verified 2026-12-10) states that `gem push` uses `$HOME/.gem/credentials` to authenticate to a server, and its `--key` option names `~/.local/share/gem/credentials` (the XDG location) as the other credentials file; both store the RubyGems.org API key in plaintext YAML under `:rubygems_api_key:`. The `rubygems_api_token` pattern already exists, but no existing target reached either credentials file. Fixtures plant a dummy token in a fixture credentials file; the mutation check confirms the new (`credentials`, `rubygems_api_token`) pair and the `--only rubygems` check fail when the target wiring is broken. No local .gem directory existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: PyPI (pypirc). The Python Packaging User Guide's .pypirc specification (packaging.python.org, verified 2026-12-10) names `$HOME/.pypirc` as the file twine / distutils read repository credentials from, warns the password is stored in plain text, and shows the token form (`username = __token__`, `password = <PyPI token>`). The `pypi_token` pattern already exists, but no existing target reached the loose home-root `.pypirc` file. Fixtures plant a dummy token in a fixture .pypirc; the mutation check confirms the new (`.pypirc`, `pypi_token`) pair and the `--only pypirc` check fail when the target wiring is broken. No local .pypirc existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: npm (npm). npm's own npmrc documentation (docs.npmjs.com, verified 2026-12-10) names `~/.npmrc` as the per-user config file and the registry-scoped `_authToken` setting stored there as the authentication token, written in plaintext (e.g. `//registry.npmjs.org/:_authToken=<token>`). The `npm_token` pattern already exists, but no existing target reached the loose home-root `.npmrc` file. Fixtures plant a dummy token in a fixture .npmrc; the mutation check confirms the new (`.npmrc`, `npm_token`) pair and the `--only npm` check fail when the target wiring is broken. No local npm install existed on kohaku-01 (no ~/.npmrc present), so the fixture layout is documentation-based.

- New scan target: OpenStack CLI (openstack). The unified OpenStack CLI (and every os-client-config application) reads cloud definitions from a `clouds.yaml` file looked up in `~/.config/openstack` on Linux, per the OpenStackClient / openstacksdk configuration documentation (verified 2026-12-10); each entry's `auth:` section holds the Keystone password in plaintext whenever password auth is used. No existing target reached `~/.config/openstack/clouds.yaml`. The password has no prefix of its own, so it is caught by the existing `generic_assignment` pattern on the `password:` line. Fixtures plant a dummy password in a fixture clouds.yaml; the mutation check confirms the new (`clouds.yaml`, `generic_assignment`) pair and the `--only openstack` check fail when the target wiring is broken. No local openstack install existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: HashiCorp Vault CLI (vault). The Vault CLI's default token helper stores the token from `vault login` in plaintext in `~/.vault-token` (the file holds the raw token and nothing else), per HashiCorp's own token helper documentation (verified 2026-12-10). That token is the credential itself. No existing target reached a loose home-root `~/.vault-token` file. The token is caught by the existing `hashicorp_vault_token` pattern (`hvs.` / `hvb.` prefix). Fixtures plant a dummy Vault token in a fixture .vault-token; the mutation check confirms the new (`.vault-token`, `hashicorp_vault_token`) pair and the `--only vault` check fail when the target wiring is broken. No local vault install existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Oracle Cloud Infrastructure CLI (oci). The OCI CLI keeps its configuration in `~/.oci/config` (INI profiles with user / fingerprint / tenancy / region and a `key_file` entry), and the API signing private key the config points at defaults to `~/.oci/oci_api_key.pem` in PEM format, per Oracle's OCI CLI configuration documentation (verified 2026-12-10). That private key is the credential itself. No existing target reached `~/.oci`. The private key is caught by the existing `private_key_block` pattern; the companion public key file (`*_public.pem`) holds no secret and is excluded. Fixtures plant a dummy private key block in a fixture oci_api_key.pem; the mutation check confirms the new (`oci_api_key.pem`, `private_key_block`) pair and the `--only oci` check fail when the target wiring is broken. No local oci install existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Google Cloud CLI (gcloud). The gcloud CLI keeps its configuration in `~/.config/gcloud` on Linux/macOS (overridable via `CLOUDSDK_CONFIG`), per Google Cloud documentation on gcloud credential storage (verified 2026-12-10): `gcloud auth login` stores refresh tokens in the SQLite `credentials.db` and cached access tokens in `access_tokens.db`, `gcloud auth application-default login` writes the plaintext `application_default_credentials.json` there, and per-account legacy credentials sit under `legacy_credentials/<account>/` as JSON. No existing target reached `~/.config/gcloud`. The ADC client_secret is caught by the existing `google_oauth_client_secret` pattern and a service-account private key by `private_key_block`. Fixtures plant a dummy client secret in a fixture application_default_credentials.json; the mutation check confirms the new (`application_default_credentials.json`, `google_oauth_client_secret`) pair and the `--only gcloud` check fail when the target wiring is broken. No local gcloud install existed on kohaku-01, so the fixture layout is documentation-based.

- New scan target: Azure CLI (az). Azure CLI keeps its local state in `~/.azure` (overridable via `AZURE_CONFIG_DIR`); since 2.30.0 the MSAL token cache (`msal_token_cache.json`) and service principal entries (`service_principal_entries.json`) are saved as plaintext files on Linux and macOS, per Microsoft Learn's MSAL-based Azure CLI documentation (verified 2026-12-10), and pre-2.30 versions saved ADAL tokens to the legacy `accessTokens.json`. No existing target reached `~/.azure`. The cached access tokens are caught by the existing `jwt` pattern. Fixtures plant a dummy JWT in a fixture msal_token_cache.json; the mutation check confirms the new (`msal_token_cache.json`, `jwt`) pair and the `--only azure` check fail when the target wiring is broken. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Tencent Cloud CLI (tccli). After `tccli configure`, each profile's key pair is saved in plaintext JSON in `~/.tccli/<profile>.credential` (the default profile is `default.credential`; the sibling `<profile>.configure` files hold only region / output settings), per Tencent Cloud's TCCLI configuration-file documentation (verified 2026-12-10). No existing target reached `~/.tccli`. The SecretId is caught by the existing `tencent_secret_id` pattern (AKID plus 32 alphanumeric characters). Fixtures plant a dummy SecretId in a fixture default.credential; the mutation check confirms the new (`default.credential`, `tencent_secret_id`) pair and the `--only tccli` check fail when the target wiring is broken. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: AWS CLI. The AWS CLI keeps its long-lived credentials in `~/.aws/credentials` (plaintext INI profiles with `aws_access_key_id` / `aws_secret_access_key` pairs) and its SSO / CLI token caches as JSON under `~/.aws/sso/cache` and `~/.aws/cli/cache` (AWS CLI documentation on configuration files and SSO token providers; verified 2026-12-10). No existing target reached these files (only the `~/.aws/amazonq` subtree was scanned). The access key ID is caught by the `aws_access_key_id` pattern; the secret access key is caught by `generic_assignment`, whose suffix rule now also accepts `_access_key` after the secret-bearing component (measured on the fixture before the fix: the `aws_secret_access_key` line was missed; after: found). Fixtures plant dummy credentials in a fixture `credentials` file; the mutation check confirms the new aws_access_key_id pair and the `--only aws` check fail when the target wiring is broken. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Scaleway CLI (scw). The Scaleway configuration file is a `config.yaml` file shared between the Scaleway CLI and the other Scaleway developer tools, at `~/.config/scw/config.yaml` by default (the Scaleway SDK configuration-file documentation; verified 2026-12-10): it holds the `access_key` / `secret_key` pair in plaintext, at the top level and under named `profiles:`. No existing target reached `~/.config/scw/config.yaml`. The secret has no prefix of its own in this file, so it is caught by the `generic_assignment` pattern on the `secret_key:` line; that pattern previously missed `secret_key:` assignments entirely (the secret-bearing component had to sit directly before the separator), so it now also accepts a `_key` / `_token` suffix after the component — measured on the fixture config before the fix (0 findings) and after (the dummy secret is found). The (`config.yaml`, `generic_assignment`) expected pair already existed from another target, so detection for this target is fixed by the `--only scaleway` check; the mutation check confirms that check fails when the target wiring is broken. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Exoscale CLI (exo). exo saves its configuration to `exoscale.toml` under `~/.config/exoscale/` on Linux (the exoscale/cli README's Configuration section; verified 2026-12-10): each `[[accounts]]` entry holds `key = "API_KEY"` and `secret = "API_SECRET"` in plaintext. No existing target reached `~/.config/exoscale/exoscale.toml`. The secret is caught by the `generic_assignment` pattern on the `secret =` line. Fixtures plant a dummy secret in a fixture exoscale.toml; the mutation check confirms the new (`exoscale.toml`, `generic_assignment`) pair and the `--only exoscale` check fail when the target wiring is broken. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: UpCloud CLI (upctl). upctl reads its credentials from a plaintext YAML config file at `~/.config/upctl.yaml` (UpCloud's getting-started guide for the CLI and the upcloud-cli README; verified 2026-12-10): the file holds a subaccount `username:` / `password:` pair, or a `token:` in the newer token form, in plaintext. No existing target reached `~/.config/upctl.yaml`. The password has no prefix of its own, so it is caught by the `generic_assignment` pattern on the `password:` line. Fixtures plant a dummy password in a fixture upctl.yaml; the mutation check confirms the new (`upctl.yaml`, `generic_assignment`) pair and the `--only upctl` check fail when the target wiring is broken. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Kubernetes kubeconfig. kubectl reads its default kubeconfig from `~/.kube/config` (Kubernetes documentation on organizing cluster access; verified 2026-12-10), and a kubeconfig's `users:` entries hold the credentials used to authenticate to clusters in plaintext YAML — a bearer `token:` or a basic-auth `password:` sits directly in the file. No existing target reached `~/.kube/config`. The token has no prefix of its own, so it is caught by the `generic_assignment` pattern on the `token:` line. Fixtures plant a dummy token in a fixture kubeconfig; the mutation check confirms the new (`config`, `generic_assignment`) pair and the `--only kubeconfig` check fail when the target wiring is broken. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Yandex Cloud CLI (yc). The Yandex Cloud CLI stores its profiles in a plaintext YAML config file at `~/.config/yandex-cloud/config.yaml`, and the official CLI configuration docs name `token` as the profile parameter used for authentication (verified 2026-12-10). No existing target reached `~/.config/yandex-cloud/config.yaml`. The token has no prefix of its own, so it is caught by the `generic_assignment` pattern on the `token:` line. The (`config.yaml`, `generic_assignment`) expected pair already existed from another target, so detection for this target is fixed by the `--only yc` check; the mutation check confirms that check fails when the target wiring is broken. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Alibaba Cloud CLI (aliyun). The credentials saved by `aliyun configure` are stored in a plaintext JSON config file at `~/.aliyun/config.json`, whose profiles carry `access_key_id` / `access_key_secret` in plaintext (verified 2026-12-09). No existing target reached `~/.aliyun/config.json`. The secret has no prefix of its own, so it is caught by the `generic_assignment` pattern on the `access_key_secret` line. The (`config.json`, `generic_assignment`) expected pair already existed from another target, so detection for this target is fixed by the `--only aliyun` check; the mutation check confirms that check fails when the target wiring is broken. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: IONOS Cloud CLI (`ionosctl`). Per the ionosctl documentation (pkg.go.dev `github.com/ionos-cloud/ionosctl`, verified 2026-12-16), `ionosctl login` stores reusable credentials in plaintext in a config file under the per-user ionosctl directory — `config.json` in the v6 layout and `config.yaml` in the current layout, at `~/.config/ionosctl/` on Linux, `~/Library/Application Support/ionosctl/` on macOS and `%APPDATA%/ionosctl/` on Windows; the JSON `password` / `token` fields and the YAML profile `credentials.password` / `credentials.token` entries are caught by the existing `generic_assignment` pattern (probe-confirmed; ordinary username and API-URL lines do not fire). Fixtures plant dummy credentials in a fixture config.yaml; the dedicated test also covers config.json, and the mutation check confirms the expected pairs fail when the target wiring is broken. No local ionosctl config existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: STACKIT (`stackit`). Per the STACKIT SDK documentation (github.com/stackitcloud/stackit-sdk-go, verified 2026-12-16), the SDK and CLI read service-account credentials from a plaintext JSON credentials file at `~/.stackit/credentials.json` (the `STACKIT_CREDENTIALS_PATH` override is out of scope); the file's keys are environment-variable names and the token flow stores a long-lived `STACKIT_SERVICE_ACCOUNT_TOKEN` there in plaintext, caught by the existing `generic_assignment` pattern (probe-confirmed; the service-account email entry does not fire). Fixtures plant a dummy token in a fixture credentials.json, and the mutation check confirms the expected pair fails when the target wiring is broken. No local STACKIT credentials file existed on kohaku-01, so the fixture layout is documentation-based.
- New scan target: Vultr CLI. The Vultr CLI (vultr-cli) reads its API key from a plaintext YAML config file at `~/.vultr-cli.yaml` by default (the `--config` flag default is `$HOME/.vultr-cli.yaml`), and the file's only field is `api-key`, stored in plaintext (vultr-cli README; verified 2026-12-09). No existing target reached `~/.vultr-cli.yaml`. The key has no prefix of its own, so it is caught by the `generic_assignment` pattern on the `api-key:` line. Fixtures plant a dummy key in the vultr-cli config; the mutation check confirms the new pair fails when the target wiring is broken, and `--only vultr` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Linode CLI. The Linode CLI (linode-cli) stores its configuration in a plaintext INI file at `~/.config/linode-cli` by default (overridable via `LINODE_CLI_CONFIG`), and the `linode-cli configure` flow saves the user's API token into that file in plaintext (linode-cli wiki, Configuration; verified 2026-12-09). No existing target reached `~/.config/linode-cli`. The token has no prefix of its own, so it is caught by the `generic_assignment` pattern on the `token = "..."` line. Fixtures plant a dummy token in the linode-cli config; the mutation check confirms the new pair fails when the target wiring is broken, and `--only linode` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Hetzner Cloud CLI (hcloud). The hcloud CLI stores its configuration in a plaintext TOML file — `~/.config/hcloud/cli.toml` by default (Windows: `%APPDATA%\hcloud\cli.toml`) — and every context in that file always stores its API token in plaintext (hcloud configuration reference, hetznercloud/cli docs; verified 2026-12-09). No existing target reached `~/.config/hcloud`. The token has no prefix of its own, so it is caught by the `generic_assignment` pattern on the `token = "..."` line. Fixtures plant a dummy token in the cli.toml context; the mutation check confirms the new pair fails when the target wiring is broken, and `--only hcloud` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Neon CLI. The Neon CLI (neon / neonctl) saves the credentials granted by `neon login` (legacy alias `neonctl auth`) to a plaintext JSON file named `credentials.json` — current documentation names `~/.config/neon/credentials.json`, and the legacy neonctl layout is `~/.config/neonctl/credentials.json` (Neon docs, CLI auth / login pages; verified 2026-12-09) — and no existing target reached either directory. A `--keyring` login keeps the credential in the OS keyring instead, but the default file copy remains a working credential. The `neon_api_key` pattern already exists. Fixtures plant a dummy key in both credentials.json files; the mutation check confirms the new pair fails when the target wiring is broken, and `--only neon` scans only these files. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Fly.io flyctl. flyctl stores its login access token in a plaintext YAML config at `~/.fly/config.yml` under the `access_token` key (superfly/flyctl: `flyctl/flyctl.go` returns `path.Join(configDir, "config.yml")`, `internal/config/file.go` `ReadAccessToken` / `SetAccessToken` read and write the `access_token` field, and `internal/config/config.go` names `ConfigAPIToken = "access_token"`; verified 2026-12-09 via gh api) — and no existing target reached the `~/.fly` directory. The `flyio_token` pattern already exists. Fixtures plant a dummy token in `.fly/config.yml`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only flyctl` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Railway CLI. The Railway CLI stores its browser-login session in plaintext JSON config files under `~/.railway` — `config.json` for production, with `config-staging.json` and `config-dev.json` for the other environments (railwayapp/cli `src/config.rs`: `get_root_config_file_path()` joins the home directory with those paths by environment, and the `RailwayConfig` record's `user` section carries the `accessToken` / `refreshToken` fields; verified 2026-12-09) — and no existing target reached any of these files. Fixtures plant a dummy token in `.railway/config.json`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only railway` scans only these files. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Vercel CLI. The Vercel CLI stores its login token in a plaintext JSON auth file named `auth.json` (the AuthConfig record's `token` field) inside the platform data directory for `com.vercel.cli` — `~/.local/share/com.vercel.cli/auth.json` on Linux and `~/Library/Application Support/com.vercel.cli/auth.json` on macOS, with the legacy layout at `~/.now/auth.json` (vercel/vercel `packages/cli-config/src/paths.ts`: `getDataPath()` resolves the `com.vercel.cli` data directory via xdg-app-paths, `getGlobalPathConfig()` lists `~/.now` as the legacy config location, and `getAuthConfigFilePath()` names the file `auth.json`; verified 2026-12-09) — and no existing target reached any of these files. Fixtures plant a dummy token in `.local/share/com.vercel.cli/auth.json`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only vercel` scans only these files. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Wrangler (Cloudflare). `wrangler login` writes its OAuth credentials (the `oauth_token` / `refresh_token` fields of the UserAuthConfig record) to a plaintext TOML user auth config file — typically `~/.config/.wrangler/config/default.toml` on Linux/macOS, with the legacy home-dir layout at `~/.wrangler/config/default.toml` (cloudflare/workers-sdk `packages/workers-auth`: `config-file/auth.ts` defines the token fields and the package CHANGELOG names the `~/.config/.wrangler/config/default.toml` location; verified 2026-12-09) — and no existing target reached either file. Newer Wrangler versions may keep the token in an encrypted store, but leftover plaintext copies remain a working credential. Fixtures plant dummy tokens in `.config/.wrangler/config/default.toml`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only wrangler` scans only these files. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Netlify CLI. `netlify login` stores the account-level access token in a global `config.json` — `~/.config/netlify/config.json` on Linux, `~/Library/Preferences/netlify/config.json` on macOS, `%APPDATA%\\netlify\\Config\\config.json` on Windows, with older installs using `~/.netlify/config.json` — per Netlify's own CLI get-started documentation (verified 2026-12-09). Recent CLI versions move the token to the OS keychain, but leftover plaintext copies (and the legacy-storage fallback) remain a working credential, and no existing target reached any of these files, even though the `netlify_access_token` (`nfp_...`) pattern already existed. Fixtures plant a dummy token in `.config/netlify/config.json`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only netlify` scans only these files. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: n8n. The open-source workflow automation platform (with native AI / LLM agent nodes) keeps its per-user state in `~/.n8n` by default (`N8N_USER_FOLDER` changes the parent): `database.sqlite` -- workflows, the saved Credentials (provider API keys and OAuth tokens, stored encrypted), users, variables and execution records -- plus a file named `config` (no extension) whose JSON holds the instance `encryptionKey`; n8n generates that key on first launch and saves it in the same folder as the database, so the database and the key belong together and a leftover copy is a working credential store -- all outside every existing target. Server logs under `logs/` are included. Layout follows the n8n documentation (docs.n8n.io, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `config` encryption-key record, the `database.sqlite` credential record and a `logs/n8n.log` line; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only n8n` scans only this folder.

- New scan target: Weights & Biases (wandb). `wandb login` stores the API key in plaintext in `~/.netrc` (the password of the W&B host entry; wandb/wandb source wandb/sdk/lib/wbauth/wbnetrc.py and the PyPI page, verified 2026-12-09) — a loose home-root file outside every existing target, even though the `wandb_v1_` key pattern already existed. Fixtures plant a dummy key in `.netrc`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only wandb` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Supabase CLI. After `supabase login`, the personal access token is stored in the OS keyring; when native credentials storage is unavailable it is written to a plain text file at `~/.supabase/access-token`, per Supabase's own CLI reference (verified 2026-12-09) — a directory no existing target reached, even though the `supabase_access_token` pattern already existed. Fixtures plant a dummy token in `.supabase/access-token`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only supabase` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Pulumi CLI. After `pulumi login`, the backend access token is recorded in `~/.pulumi/credentials.json` (the `accessTokens` map and each account's `accessToken` field), per Pulumi's own State and Backends documentation (verified 2026-12-09) — a directory no existing target reached, even though the `pulumi_access_token` pattern already existed. Fixtures plant a dummy token in `.pulumi/credentials.json`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only pulumi` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: doctl (DigitalOcean CLI). `doctl auth init` stores the DigitalOcean API access token in plaintext in `~/.config/doctl/config.yaml` (the top-level `access-token` entry; the Linux / XDG default location), per DigitalOcean's own doctl documentation (verified 2026-12-09) — a directory no existing target reached, even though the `digitalocean_token` (`dop_v1_`) pattern already existed. Fixtures plant a dummy token in `.config/doctl/config.yaml`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only doctl` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Terraform CLI. `terraform login` saves the HCP Terraform / Terraform Enterprise API token in plaintext in `~/.terraform.d/credentials.tfrc.json` (JSON `credentials.<hostname>.token` entries), per HashiCorp's own `terraform login` documentation (verified 2026-12-09) — a directory no existing target reached. Fixtures plant a dummy token in `.terraform.d/credentials.tfrc.json`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only terraform` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: MLflow. MLflow reads basic-auth credentials from `~/.mlflow/credentials`, an INI file whose `[mlflow]` section holds `mlflow_tracking_password`; MLflow's own basic-auth documentation states the password is stored unencrypted on disk (verified 2026-12-09 against mlflow/mlflow `mlflow/utils/credentials.py`) — a directory no existing target reached. Fixtures plant a dummy password in `.mlflow/credentials`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only mlflow` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Comet ML. Comet ML keeps its API key in plaintext in `~/.comet.config`: `comet login` prompts for the key and saves it under the `[comet]` section as `api_key` (Comet "Configure the Comet SDK" documentation, verified 2026-12-09) — a loose home-root file outside every existing target. Fixtures plant a dummy key in `.comet.config`; the mutation check confirms the new pair fails when the target wiring is broken, and `--only comet` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: ClearML. ClearML keeps its server credentials in plaintext in `~/clearml.conf` (Linux/macOS; `%USERPROFILE%\\clearml.conf` on Windows): the HOCON `api.credentials` block holds `access_key` and `secret_key` (ClearML Configuration File reference, verified 2026-12-09) — a loose home-root file outside every existing target. Fixtures plant dummies in `clearml.conf`; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only clearml` scans only this file. No local install existed on the measured machines, so the fixture layout is documentation-based.

- New scan target: Kaggle CLI. The Kaggle CLI keeps its per-user credentials in `~/.kaggle` (Linux/macOS; `%USERPROFILE%\.kaggle` on Windows): `kaggle.json` holds the legacy API credentials as `{"username": ..., "key": ...}` with the API key in plaintext, and the extensionless `access_token` file holds the OAuth access token — all outside every existing target. Layout follows the Kaggle/kaggle-cli documentation (docs/configuration.md and skills/references/auth.md, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in `kaggle.json` and the `access_token` file; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only kaggle` scans only this folder.

- New scan target: Atomic Agent. The local-first terminal / desktop agent keeps everything it persists in one state directory, `~/.atomic-agent` by default: the root `.env` holds secrets (provider API keys and bot tokens) in plaintext, `config.json` is the plain-JSON settings file, `sessions.sqlite` holds chats and their history, `memory.sqlite` holds agent memory, traces are NDJSON, and backup subtrees hold further copies of `config.json` and `.env` — all outside every existing target. The downloaded-models subtree is not records and stays out of scope. Layout follows the Atomic Agent documentation (atomicagent.io, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `.env` secrets file, the `config.json` settings record, the `sessions.sqlite` chat record and the `memory.sqlite` record; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only atomic-agent` scans only this folder.

- New scan target: Tabnine. The AI code assistant keeps its user-level state under `~/.tabnine`: its current distribution is a Tabnine-flavoured OpenCode whose launcher sets `OPENCODE_CONFIG_DIR` to `~/.tabnine/opencode/config`, so that folder's `opencode.json` is a standard OpenCode config holding provider API keys and MCP server definitions with literal headers / env values in plaintext JSON — a different path from the personal `~/.config/opencode` folder the OpenCode target already scans. The same home holds the Tabnine CLI's `agent/settings.json` and `mcp_servers.json`, whose MCP server entries carry Authorization headers with API keys — all outside every existing target. The `models/` subtree (downloaded model files) is not records and stays out of scope. Layout follows the Tabnine documentation (docs.tabnine.com, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `opencode.json` config record, the `agent/settings.json` record and the `mcp_servers.json` record; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only tabnine` scans only this folder.

- New scan target: Node-RED. The flow-based automation tool (widely used for home automation and LLM / API integrations) stores all user data by default in a directory called `.node-red` under the user's home directory (the `userDir` setting changes it): `flows_cred.json` -- the credentials of the flow nodes (service passwords, API keys and OAuth tokens), encrypted by default -- `settings.js`, whose `credentialSecret` property is the user-chosen key that decrypts them, and `.config.runtime.json`, which holds the system-generated credential key when no `credentialSecret` is set. The credential file and its key sit in the same folder, so a leftover copy of this directory is a working credential store -- all outside every existing target. The `node_modules/` subtree (installed palette node code) and the `lib/` subtree (user library code) are not records and stay out of scope. Layout follows the Node-RED documentation (nodered.org, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `flows_cred.json` credential record, the `settings.js` credentialSecret line and the `.config.runtime.json` runtime record; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only nodered` scans only this folder.

- New scan target: Langflow. The open-source visual framework for LLM agents and workflows keeps its Desktop database at `~/.langflow/data/database.db` on macOS and, for OSS installs, uses its config directory (`LANGFLOW_CONFIG_DIR`, `~/.langflow` in documented layouts) for logs, file storage and secret keys; with `LANGFLOW_SAVE_DB_IN_CONFIG_DIR=True` the SQLite database (flows, saved variables / provider credentials, users and message / transaction records) is stored in that same directory. The `secret_key` file there decrypts the stored variables, so the database and the key belong together and a leftover copy is a working credential store -- all outside every existing target. Layout follows the Langflow memory / storage documentation (docs.langflow.org, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `data/database.db` credential record and a `logs/langflow.log` line; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only langflow` scans only this folder.

- New scan target: Flowise. The visual LLM-app and agent builder keeps its server state in `~/.flowise` by default (`DATABASE_PATH` defaults there, `BLOB_STORAGE_PATH` to `~/.flowise/storage`, and documented deployments point `SECRETKEY_PATH` and `LOG_PATH` into the same folder): `database.sqlite` -- the chatflows, the saved Credentials (provider API keys, stored encrypted), chat messages and Flowise's own API keys -- the `encryption.key` file that decrypts those credentials, and the server logs under `logs/` -- all outside every existing target. The database and the key belong together, so a leftover copy of this folder is a working credential store. The `storage/` subtree of user-uploaded files stays out of scope. Layout follows the project's environment-variable documentation (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `database.sqlite` credential record and a `logs/flowise.log` line; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only flowise` scans only this folder.

- New scan target: Witsy. The BYOK desktop AI assistant and universal MCP client keeps all persistent data under Electron's userData path (`~/.config/Witsy` on Linux, `~/Library/Application Support/Witsy` on macOS, `%APPDATA%\Witsy` on Windows): `settings.json` -- the primary configuration with per-engine base URLs and model lists, MCP server definitions whose env / headers can carry literal secrets, experts and plugin settings -- `engines/{engine}.json`, `apiKeys.json` (the OS-encrypted API key store, `apiKeys-debug.json` when DEBUG is set), `cli.json` (the bundled CLI's persisted configuration and truncated conversation history) and the locally stored conversation history -- all outside every existing target. Current versions extract apiKey fields from settings.json into the encrypted apiKeys.json, but the rest of the configuration stays in plaintext records in this folder. The Electron browser-storage/cache trees stay out of scope. Layout follows the project's own source documentation (src/main/config.ts, via the DeepWiki mirror, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `settings.json` MCP header block and the `cli.json` history record; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only witsy` scans only this folder.

- New scan target: Msty. The multi-provider desktop AI chat client keeps its per-user app data in one folder (`~/.config/Msty` on Linux, `~/Library/Application Support/Msty` on macOS, `%APPDATA%\Msty` on Windows), and its Default workspace is created inside that folder, holding `msty.db` -- the SQLite store of all chat history, message trees and branches -- `workspace.config`, `settings.json` and, only when the user unchecks "Save key securely in keychain", `api_keys.json`, the unencrypted plaintext JSON store of the provider API keys -- all outside every existing target. Workspaces created at custom locations outside the app data folder stay out of scope, as do the Electron browser-storage/cache trees, the `knowledge_stacks/` embedding stores and the bundled msty-local binary/library trees. Layout follows the project's documentation (workspace structure / troubleshooting, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `api_keys.json` store and the `msty.db` chat database; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only msty` scans only this folder.

- New scan target: Devin. Devin CLI (Cognition's terminal coding agent) follows the XDG layout on macOS and Linux: the configuration folder `~/.config/devin` holds `config.json` and `mcp_config.json`, whose MCP server env blocks can carry plaintext secrets, and the data folder `~/.local/share/devin` holds `credentials.toml` -- the persistent plaintext API token written by `devin auth login` -- `sso_tokens.toml`, and the session history database under `cli/` (the air-gapped build uses `cli-federal/` beside it); on Windows both collapse into `%APPDATA%\devin`, and the bundled SDK CLI keeps the same kinds of state under `~/.devin-sdk` -- all outside every existing target. Layout follows the project's official documentation (Devin Auth / Configuration File / On-Disk Formats, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `mcp_config.json` env entry and the `credentials.toml` token; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only devin` scans only these folders.

- New scan target: Nanocoder. The local-first CLI coding agent splits its per-user state across a configuration folder (`~/.config/nanocoder` on Linux, `~/Library/Preferences/nanocoder` on macOS, `~/AppData/Roaming/nanocoder` on Windows) holding `agents.config.json` -- whose provider entries carry a plaintext `apiKey` -- and `nanocoder-preferences.json`, and a data folder (`~/.local/share/nanocoder` on Linux, `~/Library/Application Support/nanocoder` on macOS) holding the auto-saved full conversation history under `sessions/` and per-session files under `artifacts/`, with legacy user-level files at `~/.agents.config.json` and `~/.nanocoder-preferences.json` -- all outside every existing target. Layout follows the project's official documentation (Configuration / Preferences / Session Management, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `agents.config.json` provider entry and a saved session file; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only nanocoder` scans only these folders.

- New scan target: Khoj. The self-hosted personal AI assistant keeps all per-user state in one home directory, `~/.khoj`: the official self-hosting setup places the deployment `docker-compose.yml` there, whose environment entries hold `KHOJ_ADMIN_PASSWORD`, `KHOJ_DJANGO_SECRET_KEY` and provider API keys in plaintext, the classic pip install keeps `khoj.yml` there with the plaintext `openai-api-key` field, and the conversation log file under `processor/conversation/` holds the full chat record -- all outside every existing target. The `search/` subtree holds downloaded search/embedding models and stays out of scope. Layout follows the project's official self-hosting documentation and README (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `khoj.yml` config and a conversation log file; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only khoj` scans only this directory.

- New scan target: PAR LLAMA. The terminal UI for Ollama and the major cloud providers (the `parllama` package on PyPI) keeps everything in one data directory, which defaults to `~/.parllama`: the `.env` file there is one of the variable sources the app loads, the provider API keys entered on the Options tab are persisted with the app settings, and every saved chat session is stored as a JSON file holding the full prompt/response record (since v0.3.10 images are stored inside the chat session JSON files) -- all outside every existing target. The `themes/` subtree holds theme definitions only and stays out of scope. Layout follows the project's PyPI README "Command line arguments" / "Environment Variables" sections (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the `.env` file and a saved chat session file; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only parllama` scans only this directory.

- New scan target: YAICLI. The terminal AI assistant (the `yaicli` package on PyPI, the `ai` CLI) stores the provider API key in plaintext in its INI config file `~/.config/yaicli/config.ini` and keeps the history of the user's interactions (prompts and commands discussed, 500 entries by default) in the loose home-root file `~/.yaicli_history` -- both outside every existing target. The saved-chat folder is user-configurable and defaults to a temp directory, so it stays out of scope. Layout follows the project's PyPI README "Configuration" / "History Management" sections (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the config file and the history file; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only yaicli` scans only these files.

- New scan target: LemonPie. The lightweight terminal Ollama client (famousastronaut/lemonpie, distributed as lemonpie-cli on PyPI) keeps its configuration and persisted chat sessions in the OS-standard user directories resolved through platformdirs -- the config folder is `~/.config/lemonpie` on Linux and `~/Library/Application Support/lemonpie` on macOS, and the session histories live in a `sessions/` folder under `~/.local/share/lemonpie` on Linux and under the same Application Support folder on macOS. The config file holds the server URL, which can embed credentials for a remote or proxied Ollama endpoint, and every session file holds the full prompt/response history of a chat -- which was outside every existing target. Layout follows the project's PyPI README "Configuration" section (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the config file and a session history; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only lemonpie` scans only these folders.

- New scan target: Konsolai. The plan-first terminal coding agent (SniksaX/Konsolai) keeps its per-user configuration in the XDG config folder -- `$XDG_CONFIG_HOME/konsolai` or `~/.config/konsolai` -- holding the extensionless `secrets` file (mode 0600), where `/set key` saves each cloud provider's API key in plaintext (the key never goes into `config.yaml`), `config.yaml` itself, whose MCP server entries can hold literal env/header values and whose `database.url` can hold a password, and the timestamped `config.yaml.bak-<YYYYmmdd-HHMMSS>` backups that every `/set default` rewrite leaves beside it, which carry the same content as the live file -- which was outside every existing target. Layout follows the project's own README and docs/configuration.md (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the secrets file and a timestamped config backup; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only konsolai` scans only this folder.

- New scan target: smartcat. The pipe-friendly LLM CLI (efugier/smartcat) keeps all per-user state in one config folder -- `$HOME/.config/smartcat` by default, overridable with `SMARTCAT_CONFIG_PATH` -- holding `.api_configs.toml`, the credential store whose per-provider sections carry a plaintext `api_key`, `prompts.toml`, and `conversation.toml`, the auto-managed record of the latest conversation -- which was outside every existing target. Layout follows the project's own README "Configuration" section and source (src/config/mod.rs, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the credential store and the conversation record; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only smartcat` scans only this folder.

- New scan target: Tenere. The Rust TUI for chatting with LLMs (pythops/tenere) resolves its per-user folders through the `dirs` crate -- `config.toml` inside the OS config folder's `tenere/` directory (`~/.config/tenere` on Linux, `~/Library/Application Support/tenere` on macOS, `~/AppData/Roaming/tenere` on Windows), whose `[chatgpt]` `openai_api_key` and `[llamacpp]` `api_key` entries can carry plaintext API keys, and every saved chat as an extensionless `tenere.archive-<index>` file inside the OS data folder's `tenere/` directory (`~/.local/share/tenere` on Linux, the same Application Support / Roaming folder as the config on macOS / Windows) -- was outside every existing target. Layout follows the project's own source (src/config.rs / src/history.rs, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is source-based. Fixtures plant dummies in the config file and two archive files; the mutation check confirms the new archive pairs fail when the target wiring is broken, and `--only tenere` scans only these folders.

- New scan target: Letta. Letta (formerly MemGPT) and its current CLI, Letta Code (@letta-ai/letta-code), resolve all per-user state from the home directory plus `.letta` on every OS -- the top-level `settings.json` (whose `env` block and deprecated `refreshToken` can carry credentials), `sessions.jsonl` and, for the retired V1 Python server, the `letta.db` / `sqlite.db` SQLite stores of agent state, memories and the full message history, plus the flattened per-agent, per-conversation records under `transcripts/` and the local backend's stores under `lc-local-backend/` (`agents/*.json`, per-conversation `messages.jsonl` histories and `providers/auth.json`) -- was outside every existing target. The legacy `~/.config/letta/settings.json` path is scanned as part of the same target. Layout follows the Letta Code settings documentation and the letta-code source (settings-manager.ts, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. The `agents/` MemFS memory git clones and the `projects/` spilled-tool-output tree stay out of scope. Fixtures plant dummies in the database, sessions, transcript, message-history and provider-auth stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only letta` scans only these stores.

- New scan target: text-generation-webui (textgen). The self-hosted LLM web UI (oobabooga/text-generation-webui, now oobabooga/textgen) keeps its per-user records under `user_data/` inside the install folder -- so a home install lands in `~/text-generation-webui/user_data`, and the renamed `~/textgen/user_data` root is also checked -- holding the conversation histories saved as JSON logs under `logs/` (chat/, instruct/ and notebook/ subfolders), the UI settings under `settings/` and as top-level records, and `CMD_FLAGS.txt` at the user_data root, whose persistent command-line flags can include the `--api-key` value that guards the built-in API. That user_data tree was outside every existing target. Layout follows the project's own README / install documentation (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. The `models/` / `loras/` / `cache/` / `training/` trees and the `characters/` / `presets/` definition trees stay out of scope. Fixtures plant dummies in the flags, settings and chat / instruct log stores; the mutation check confirms the new log pairs fail when the target wiring is broken, and `--only textgen` scans only these stores.

- New scan target: DeepChat. The open-source desktop AI client's (ThinkInAIXYZ/deepchat) Electron userData folder (`~/.config/DeepChat` on Linux, with the macOS `~/Library/Application Support/DeepChat` and Windows `%APPDATA%\\DeepChat` roots also checked) -- holding `app_db/agent.db`, the SQLite store for provider, MCP and app settings and the chat projections (with the legacy `app_db/chat.db`), the top-level JSON records (`app-settings.json`, whose provider entries can carry plaintext API keys, `mcp-settings.json`, `custom_prompts.json`, `system_prompts.json`, `database-security.json`) and the built-in agent's native session history under `dim/` -- was outside every existing target. Layout follows the project's own data-locations reference (`.agents/skills/deepchat-data-import/references/data-locations.md`, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. The Electron browser-storage trees and cache trees stay out of scope. Fixtures plant dummies in the database, MCP-settings and session stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only deepchat` scans only these stores.

- New scan target: SillyTavern. The self-hosted LLM front end's (SillyTavern/SillyTavern) data root -- `./data` relative to the install folder by default (the `dataRoot` key in `default/config.yaml`), so a home install lands in `~/SillyTavern/data` and the lowercase `~/sillytavern/data` root is also checked -- holds one folder per user handle (default `default-user`, per `src/constants.js`), each with `secrets.json` at its root, the plaintext store for the provider API keys entered in the UI (`src/endpoints/secrets.js`: `api_key_openai`, `api_key_claude`, `api_key_makersuite` and dozens more), plus `settings.json`, the chat transcripts under `chats/` and `group chats/`, and the `backups/` tree, whose files include chat backups and the `secrets_migration_*.json` secret-store backups. That data root was outside every existing target. Layout follows the project's own source (`default/config.yaml`, `src/constants.js`, `src/users.js`, `src/endpoints/secrets.js`, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is source-based. The `_storage` / `_uploads` stores and the thumbnail and asset trees stay out of scope. Fixtures plant dummies in the secrets, settings, chat and backup stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only sillytavern` scans only these stores.

- New scan target: Plandex. The Plandex CLI's (plandex-ai/plandex, a terminal coding agent) per-user home folder `~/.plandex-home-v2` -- holding the sign-in token store `auth.json` (the CLI source's HomeAuthPath) and `accounts.json` at the top level, the per-project records under `<project-id>/` (`current-plans-v2.json` and the per-plan `settings-v2.json` model settings), and the model-credential store `<user-id>/<org-id>/creds.json`, which holds the provider API keys entered for custom models -- was outside every existing target. The `cache/` tree is the tiktoken tokenizer cache (the CLI points TIKTOKEN_CACHE_DIR at it), not a record, so it stays out of scope, as does the per-project `.plandex-v2` tree, which lives in each project folder rather than the home tree. Layout follows the public plandex-ai/plandex source (app/cli/fs/fs.go, app/cli/lib/current.go, app/cli/lib/model_credentials.go, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is source-based. Fixtures plant dummies in the auth, credentials and plan-settings stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only plandex` scans only these stores.

- New scan target: Kiro IDE. The Kiro IDE editor's (AWS's agentic editor, a VS Code fork, distinct from Kiro CLI whose `~/.kiro` store the kiro target already scans) own user-data root -- holding the agent records under `User/globalStorage/kiro.kiroagent/` (suffix-less agent execution records with the full conversation, tool calls and model responses, `.chat` session files, and the `workspace-sessions/` JSON records with their `sessions.json` index, plus the `dev_data/` and `index/` SQLite stores), the global state database `User/globalStorage/state.vscdb` and the per-workspace `User/workspaceStorage/<workspace>/state.vscdb` databases (Linux, macOS and Windows roots are checked) -- was outside every existing target. Layout follows the AWS Builder Center session-recovery write-up, the kiro-history path table and Kiro telemetry/storage write-ups (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the global database, workspace-session and execution-record stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only kiro-ide` scans only these stores.

- New scan target: Trae. The Trae editor's (ByteDance's VS Code fork with a built-in AI agent) own user-data root -- holding the per-workspace chat databases `User/workspaceStorage/<workspace>/state.vscdb` (the icube store), the global state database `User/globalStorage/state.vscdb` (custom agents under `currentAgentData_*` / `localAgentData_*` entries and the cached model list) and the user MCP definitions in `User/mcp.json`, whose server `env` blocks can carry plaintext secrets (Linux, macOS and Windows roots are checked) -- was outside every existing target (the cody / void / qoder targets check other editors' roots). Layout follows the ai-recap and claude-code-history-viewer storage maps (Trae workspace database listed as tested) and the Sync Keymapping extension documentation (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the global database, workspace database and MCP config stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only trae` scans only these stores.

- New scan target: Qoder. Qoder CLI's per-user folder `~/.qoder` -- holding `settings.json` at the top level (whose `mcpServers` entries can hold plaintext secrets) and the per-project session records under `projects/` (one `<session-id>.jsonl` conversation log per session plus the `<session-id>/state.json` session state) -- was outside every existing target, as was the Qoder IDE's global state database `User/globalStorage/state.vscdb` under its own `Qoder` user-data root (Linux, macOS and Windows roots are checked), whose `aicoding-chat-<uuid>` entries hold the IDE chats. Layout follows the official Qoder CLI documentation (docs.qoder.com/cli/sessions and /cli/settings-reference, verified 2026-12-09) for the CLI store and the deja-vu project's Qoder session-history guide for the IDE store; no local install existed on the measured machines, so the fixture layout is documentation-based. The `agents/` / `commands/` definition trees stay out of scope. Fixtures plant dummies in the settings, session-transcript, session-state and IDE database stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only qoder` scans only these stores.

- Cursor target extension: the desktop IDE's global state database. The Cursor IDE (a VS Code fork) stores every composer / agent conversation in the `cursorDiskKV` table of `User/globalStorage/state.vscdb` (`composerData:<id>` session headers, `bubbleId:<id>:<bubble>` message rows) under its own `Cursor` user-data root -- `~/.config/Cursor` on Linux, `~/Library/Application Support/Cursor` on macOS, `%APPDATA%\\Cursor` on Windows -- which was outside every existing target (the cursor target scanned only the agent CLI's `~/.cursor` and `~/.config/cursor`; the cody / void targets check other editors' roots). The `cursor` target now scans that database (with its `-wal` / `-shm` sidecars) under all three roots. Layout follows the Cursor forum's chat-recovery write-ups and independent state.vscdb readers (verified 2026-12-09); no local Cursor IDE install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant a dummy in the database file; the mutation check confirms the new pair fails when the target wiring is broken, and `--only cursor` scans it as part of the cursor stores.


- New scan target: Void. The Void editor (voideditor/void, a VS Code fork) stores its built-in AI agent's chat threads in the editor's global state database `User/globalStorage/state.vscdb` -- as the `void.chatThreadStorageII` application-scope storage value, with provider settings (including API keys) under `void.settingsServiceStorageII` in the same database -- under the application's own `Void` user-data root (Linux, macOS and Windows roots are checked), which was outside every existing target (the cody target checks only the Code / VSCodium / Code - Insiders roots). Layout follows the public voideditor/void source (chatThreadService.ts / storageKeys.ts / product.json, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is source-based. Fixtures plant a dummy in the database file; the mutation check confirms the new pair fails when the target wiring is broken, and `--only void` scans only this database.

- New scan target: Cody. Sourcegraph Cody's VS Code extension (`sourcegraph.cody-ai`) stores its full chat history in the editor's global state database `User/globalStorage/state.vscdb` -- as the `cody-local-chatHistory-v2` global-state value -- rather than in files inside its own extension folder, which holds only a local search index, so the database (checked under the Code / VSCodium / Code - Insiders roots on Linux, macOS and Windows) was outside every existing target. Layout follows the public sourcegraph/cody-public-snapshot (VS Code extension 1.116.0, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is source-based. Fixtures plant a dummy in the database file; the mutation check confirms the new pair fails when the target wiring is broken, and `--only cody` scans only this database.

- New scan target: K8sGPT. The Kubernetes troubleshooting CLI's per-user config folder -- `~/.config/k8sgpt` on Linux (macOS `~/Library/Application Support/k8sgpt` and Windows `%LOCALAPPDATA%\k8sgpt` roots are also checked) -- holding `k8sgpt.yaml`, which the project's own README states is stored in plain text, including the AI provider API keys (the providers' `password` entries), was outside every existing target; the legacy home-root `~/.k8sgpt.yaml`, migrated to the XDG location on startup, is scanned as well when it still exists. Layout follows the K8sGPT README / security self-assessment (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the config file and the legacy file; the mutation check confirms the new legacy pair fails when the target wiring is broken, and `--only k8sgpt` scans only these stores.

- New scan target: Shellix. The terminal AI client's per-user config folder `~/.config/shellix` -- holding `config.json`, the sole source of its API key / model configuration, whose OpenRouter API key is stored in plaintext accessible to the user's Linux account -- was outside every existing target. Layout follows the shellix-ai PyPI project description (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant a dummy in the config store; the mutation check confirms the new pair fails when the target wiring is broken, and `--only shellix` scans only this folder.

- New scan target: anixcode. The terminal coding agent's per-user folder `~/.config/anixcode` -- holding `settings.json` (provider, model and permission settings), `auth.json` (the API keys, stored only on the user's computer) and `sessions.db` (the session history) at the top level -- was outside every existing target. Layout follows the anixcode PyPI project description (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. The user-defined command definitions under `commands/` stay out of scope. Fixtures plant dummies in the auth, settings and session stores; the mutation check confirms the new session pair fails when the target wiring is broken, and `--only anixcode` scans only this folder.

- New scan target: CodeBuddy Code. The terminal coding agent's per-user folder `~/.codebuddy` -- holding `settings.json` / `settings.local.json` and `mcp.json` at the top level (whose `env` blocks can carry plaintext secrets), `history.jsonl`, the per-project session transcripts under `projects/`, the session data under `sessions/`, and the logs under `logs/` / `debug/`, plus the home-root main config `~/.codebuddy.json` -- was outside every existing target. Layout follows the official CodeBuddy .codebuddy Directory Structure documentation (workbuddy.ai, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. The `agents/` / `rules/` / `skills/` definition trees and the `file-history/` snapshots stay out of scope. Fixtures plant dummies in the settings, project-session and log stores; the mutation check confirms the new session pair fails when the target wiring is broken, and `--only codebuddy` scans only this folder.

- New scan target: iFlow CLI. The terminal coding agent's per-user folder `~/.iflow` -- holding `settings.json` with the `apiKey` credential in plaintext at the top level, the per-project session transcripts under `projects/`, the ACP-mode conversations under `acp/sessions/`, and the saved conversations under `conversations/` -- was outside every existing target. Layout follows the official iFlow CLI Configuration documentation (platform.iflow.cn, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. The `snapshots/` shadow-git store and `cache/` checkpoint snapshots stay out of scope. Fixtures plant dummies in the settings, project-session and ACP-session stores; the mutation check confirms the new session pair fails when the target wiring is broken, and `--only iflow` scans only this folder.

- New scan target: YottaCode. The terminal coding agent's per-user folder `~/.yottacode` -- holding the provider OAuth token stores and per-account model caches under `auth/`, the saved conversations under `sessions/` and their FTS5 index `index.sqlite`, the agent-managed memories under `memory/` (subagent run transcripts nest under `memory/projects/<slug>/subagents/`), and the top-level `config.toml` / `USER.md` records -- was outside every existing target. Layout follows the official YottaCode Configuration documentation (yottacode.ai/docs/configuration, verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. The `checkpoints/` snapshot store stays out of scope. Fixtures plant dummies in the config, index, auth, session and subagent-memory stores; the mutation check confirms the new session pair fails when the target wiring is broken, and `--only yottacode` scans only this folder.

- New scan target: AI Shell (Builder.io). The AI Shell (`@builder.io/ai-shell`, the `ai` CLI) config file `~/.ai-shell` -- a suffix-less file in the home root whose `OPENAI_KEY` entry stores the OpenAI API key in plaintext (written by `ai config set OPENAI_KEY=...`, per its README / npm page, verified 2026-12-09) -- was outside every existing target. This is a different product from Shell-AI (ricklamers/shell-ai). No local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant a dummy in the config file; the mutation check confirms the new pair fails when the target wiring is broken, and `--only ai-shell` scans only this store.

- New scan target: Shell-AI. The Shell-AI (ricklamers/shell-ai, the `shai` CLI) config folder `~/.config/shell-ai` -- holding `config.json`, whose `OPENAI_API_KEY` / `GROQ_API_KEY` entries store provider API keys in plaintext (the project documentation advises chmod 600 on the file), and `config.toml`, the current Rust rewrite's config whose per-provider `api_key` entries are likewise plaintext -- was outside every existing target. Layout follows the shell-ai README / PyPI documentation (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in both config files; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only shell-ai` scans only these stores.

- New scan target: Claude Code Router. The Claude Code Router (musistudio/claude-code-router) folder `~/.claude-code-router` -- holding `config.json`, whose Providers entries store each provider's api_key in plaintext (and which can also carry the router's own APIKEY), the application log `claude-code-router.log` and the server request logs under `logs/` -- was outside every existing target (the claude target covers `~/.claude` only). Layout follows the Claude Code Router README (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the config and both log stores; the mutation check confirms the new logs pair fails when the target wiring is broken, and `--only claude-code-router` scans only these stores.

- New scan target: howtfdoi. The howtfdoi (neckbeardprince/howtfdoi) terminal AI client's config folder `~/.config/howtfdoi` -- holding `howtfdoi.yaml`, the YAML config the first-run setup wizard writes, whose `anthropic_api_key` / `openai_api_key` entries hold provider API keys in plaintext (the project's own documentation warns the file contains API keys) -- and its XDG query-history store under `~/.local/state/howtfdoi` were outside every existing target. Layout follows the howtfdoi README / Go package documentation (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the config and history stores; the mutation check confirms the new history pair fails when the target wiring is broken, and `--only howtfdoi` scans only these stores.

- New scan target: aicommit2. The aicommit2 (tak-bro/aicommit2) CLI's INI config files -- the legacy suffix-less `~/.aicommit2` in the home root and the XDG `~/.config/aicommit2/config.ini`, whose per-provider sections (e.g. `[OPENAI]`) hold the provider API key in plaintext as a `key` entry written by `aicommit2 config set OPENAI.key=...` -- and its log store under `~/.aicommit2_log` were outside every existing target (the aicommits target covers only the predecessor tool's `~/.aicommits` file). Layout follows the aicommit2 README / configuration documentation (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the legacy config, the XDG config and the log store; the mutation check confirms the new log pair fails when the target wiring is broken, and `--only aicommit2` scans only these stores.

- New scan target: aicommits. The aicommits CLI's global config file `~/.aicommits` -- a suffix-less file in the home root whose `OPENAI_API_KEY` entry holds the provider API key in plaintext (written by `aicommits config set OPENAI_API_KEY=<key>`; its README, verified 2026-12-09, states the config commands create a `.aicommits` file in the home directory) -- was outside every existing target. No local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant a dummy in the config file; the mutation check confirms the new pair fails when the target wiring is broken, and `--only aicommits` scans only this file.

- New scan target: Hermes Agent. The Hermes Agent (Nous Research) per-user folder `~/.hermes` -- holding the suffix-less `.env` file with API keys and secrets in plaintext, `auth.json` (OAuth provider credentials), `config.yaml`, the `state.db` SQLite session/message database, and the records under `sessions/`, `logs/`, `memories/`, `cron/` and `mcp-tokens/` -- was outside every existing target. Layout follows the official Hermes Agent configuration documentation (verified 2026-12-09); no local install existed on the measured machines, so the fixture layout is documentation-based. The `skills/` definition tree stays out of scope. Fixtures plant dummies in the auth, env and session stores; the mutation check confirms the new session pair fails when the target wiring is broken, and `--only hermes` scans only this folder.

- New scan target: tgpt. The tgpt (aandrew-me/tgpt) terminal AI client\'s configuration folder -- `~/.config/tgpt` on GNU/Linux and `~/Library/Application Support/tgpt` on macOS, per its README / package documentation (verified 2026-12-09) -- was outside every existing target. It holds `proxy.txt`, the proxy configuration whose single URL can embed proxy credentials, together with the other top-level text records; conversation logs go only to a user-chosen `--log` path and stay out of scope. No local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the proxy and config stores; the mutation check confirms the new config pair fails when the target wiring is broken, and `--only tgpt` scans only this folder.

- New scan target: Mentat. The Mentat (AbanteAI) coding CLI's per-user folder `~/.mentat` -- holding the `.env` file its setup docs (PyPI mentat / mentat-ai, verified 2026-12-08) direct users to place there with `OPENAI_API_KEY` in plaintext, the user configuration (`config.yaml`), and the other top-level text records -- was outside every existing target. No local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the .env and config stores; the mutation check confirms the new config pair fails when the target wiring is broken, and `--only mentat` scans only this folder.

- New scan target: OpenCommit. The OpenCommit (`oco`) CLI's global config file `~/.opencommit` -- an INI-style suffix-less file in the home root whose `OCO_API_KEY` entry holds the provider API key in plaintext (written by `oco config set OCO_API_KEY=...`) -- was outside every existing target. Layout follows the OpenCommit README ("Your API key is stored locally in the `~/.opencommit` config file", verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant a dummy in the config file; the mutation check confirms the new pair fails when the target wiring is broken, and `--only opencommit` scans only this file.

- New scan target: Chatblade. The Chatblade CLI's per-user folders -- `~/.cache/chatblade` (one YAML file per named session, written by `yaml.dump` of the full message list; the macOS fallback is `~/Library/Caches/chatblade`) and `~/.config/chatblade` (the custom prompt files loaded with `-p`, suffix-less or legacy `<name>.yaml`) -- were outside every existing target. Layout follows the Chatblade source (`chatblade/storage.py` get_cache_path / get_session_path / load_prompt_file, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is source-based. Fixtures plant dummies in the session and prompt stores; the mutation check confirms the new session pair fails when the target wiring is broken, and `--only chatblade` scans only these stores.

- New scan target: Mel. The agentic terminal's per-user folders -- `~/.mel` (`settings.json` plus the tab configs and tab settings) and `~/.local/share/mel` (the suffix-less `auth_token` sign-in token file, the Drive objects under `drive/`, and every saved conversation as JSON under `accounts/<account>/conversations/`; on Windows the pair is `%APPDATA%\mel\config` and `%APPDATA%\mel`) -- were outside every existing target. Layout follows the official Mel Privacy documentation (openmel.dev/docs/settings/privacy, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the settings, auth-token, Drive and conversation stores; the mutation check confirms the new conversation pair fails when the target wiring is broken, and `--only mel` scans only these stores.

- New scan target: chatgpt-cli. The kardolus/chatgpt-cli folder `~/.chatgpt-cli` -- holding `config.yaml` (whose `api_key` field stores the provider key in plaintext), the conversation history as one JSON file per thread under `history/`, and the response cache as JSON files under `cache/` -- was outside every existing target. Layout follows the chatgpt-cli source (`internal/utils.go` DefaultConfigDir/DefaultDataDir/DefaultCacheDir, `config/config.go`, `history/store.go`, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is source-based. Fixtures plant dummies in the config, history and cache stores; the mutation check confirms the new history pair fails when the target wiring is broken, and `--only chatgptcli` scans only these stores.

- New scan target: Elia. The keyboard-centric terminal LLM chat client's XDG folders (`~/.config/elia/config.toml`, whose `[[models]]` entries can carry a plaintext `api_key` for a custom endpoint, and `~/.local/share/elia/elia.sqlite`, the SQLite database holding every conversation) were outside every existing target. Layout follows the Elia source (`elia_chat/locations.py`, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is source-based. The `themes/` definition folder stays out of scope. Fixtures plant dummies in the config, database and data-record stores; the mutation check confirms the new database pair fails when the target wiring is broken, and `--only elia` scans only these stores.

- New scan target: Chatbox. The cross-platform AI chat client's app data folder (`~/.config/Chatbox` on Linux, with the macOS `~/Library/Application Support/Chatbox` and Windows `%APPDATA%\Chatbox` roots also checked) -- holding `config.json` (the configuration whose provider entries can carry plaintext API keys entered in Settings), the other top-level settings records and the app logs under `logs/` -- was outside every existing target. Layout follows the Chatbox app-data layout (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The Electron browser-storage trees and cache trees stay out of scope. Fixtures plant dummies in the config, settings and log stores; the mutation check confirms the new log pair fails when the target wiring is broken, and `--only chatbox` scans only these stores.

- New scan target: oterm. The text-based LLM client's data folder (`~/.local/share/oterm` on Linux, with the macOS `~/Library/Application Support/oterm` and Windows `%APPDATA%\oterm` roots also checked) -- holding `config.json` (the provider configuration, whose provider entries can carry plaintext API keys for cloud providers), `store.db` (the SQLite database of every persistent chat session, with its messages and system prompts), `memory.db` (the long-term memory store) and the saved logs -- was outside every existing target (the ollama target covers only the Ollama runtime's `~/.ollama` home, a different product's store). Layout follows the official oterm documentation (ggozad.github.io/oterm, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `downloads/` folder of saved response images stays out of scope. Fixtures plant dummies in the session-database, config and log stores; the mutation check confirms the new database pair fails when the target wiring is broken, and `--only oterm` scans only these stores.

- New scan target: Ollama. `~/.ollama` -- the local-LLM runtime's per-user home, holding the CLI REPL prompt history in the suffix-less `history` file (plaintext prompts, which can include secrets pasted into a prompt), `config.json`, and the app / server logs under `logs/` -- was outside every existing target. Layout follows the official Ollama documentation (docs.ollama.com, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `models/` tree (downloaded model weights and their manifests) stays out of scope, as does the `id_ed25519` signing key pair, which is a key file itself rather than a record. Fixtures plant dummies in the history, config and server-log stores; the mutation check confirms the new history pair fails when the target wiring is broken, and `--only ollama` scans only these stores.

- New scan target: GPT4All. The local-LLM desktop app's data folder (`~/.local/share/nomic.ai/GPT4All` on Linux, with the macOS `~/Library/Application Support/nomic.ai/GPT4All` and Windows `%LOCALAPPDATA%\\nomic.ai\\GPT4All` roots also checked) -- holding the saved conversations as `gpt4all-*.chat` files with the full prompt/response history, the LocalDocs `localdocs_v*.db` SQLite index whose rows hold chunks of the user's own documents, the diagnostic logs and the other top-level settings records -- was outside every existing target. Layout follows the GPT4All documentation (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The downloaded model weights in the same folder stay out of scope. Fixtures plant dummies in the chat, LocalDocs database and log stores; the mutation check confirms the new chat pair fails when the target wiring is broken, and `--only gpt4all` scans only these stores.

- New scan target: Open WebUI. The data folder used as DATA_DIR (`~/.open-webui` in the official backup documentation's pip-install example) -- holding `webui.db`, the SQLite database whose tables hold the users, the full chat history, the model configurations and the persisted settings (provider API keys entered in the admin UI are persisted in that database, and the exported admin config contains them in plaintext), `audit.log` and the other top-level text records -- was outside every existing target. Layout follows the official Open WebUI documentation (docs.openwebui.com, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `uploads/` user-file store, the `vector_db/` derived vector store and the `cache/` tree stay out of scope. Fixtures plant dummies in the database, settings and audit-log stores; the mutation check confirms the new database pair fails when the target wiring is broken, and `--only openwebui` scans only these stores.

- New scan target: Claude Desktop. The app data folder (`~/.config/Claude` on Linux, with the macOS `~/Library/Application Support/Claude` and Windows `%APPDATA%\Claude` roots also checked) -- holding `claude_desktop_config.json`, the MCP server configuration whose `mcpServers` entries can carry plaintext secrets in their env blocks and command arguments, the other top-level settings records, and the app / MCP logs under `logs/` where the layout provides them -- was outside every existing target (the claude target covers Claude Code's `~/.claude` and `~/.claude.json`, a different product's stores). Layout follows the official Anthropic / MCP documentation (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The Electron browser-storage trees and the cache trees stay out of scope. Fixtures plant dummies in the desktop-config, settings and MCP-log stores; the mutation check confirms the new MCP-log pair fails when the target wiring is broken, and `--only claudedesktop` scans only these stores.

- New scan target: Kilo Code (VS Code extension). The extension's global storage (`~/.config/Code/User/globalStorage/kilocode.kilo-code`, plus the VSCodium and Code - Insiders roots) -- holding each task's records under `tasks/<task_id>/` (`api_conversation_history.json`, the full prompt/response transcript sent to the model, `ui_messages.json` and `task_metadata.json`), the MCP server definitions in `settings/mcp_settings.json` (whose env blocks can carry plaintext secrets), and the top-level state records -- was outside every existing target (the kilo target covers the Kilo CLI's own XDG stores, and the roo target covers the Roo Code fork's storage). Layout follows the Kilo Code source and documentation (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `checkpoints/` shadow git repositories are working copies of project code and stay out of scope. Fixtures plant dummies in the state, task-conversation and MCP-settings stores; the mutation check confirms the new conversation pair fails when the target wiring is broken, and `--only kiloext` scans only these stores.

- New scan target: Cherry Studio. The app data folder (`~/.config/CherryStudio` on Linux, with the macOS `~/Library/Application Support/CherryStudio` and Windows `%APPDATA%\CherryStudio` roots also checked) -- holding `Data/cherrystudio.sqlite`, the version-2 SQLite database whose tables hold the conversations, the agent sessions and the provider settings (users paste an API key per provider into the app), the agent session transcripts under `Data/Agents/`, the top-level settings records and the app logs under `logs/` -- was outside every existing target. Layout follows the official Cherry Studio documentation (cherryai.com, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `Data/Files` attachment store, the knowledge-base vector stores and the Electron browser-storage trees stay out of scope. Fixtures plant dummies in the database, settings, agent-session and log stores; the mutation check confirms the new agent-session pair fails when the target wiring is broken, and `--only cherry` scans only these stores.

- New scan target: AnythingLLM. The AnythingLLM Desktop storage folder (`~/.config/anythingllm-desktop/storage` on Linux, with the macOS `~/Library/Application Support/anythingllm-desktop/storage` and Windows `%APPDATA%\anythingllm-desktop\storage` roots also checked) -- holding `anythingllm.db`, the SQLite application database whose tables hold the workspaces, the full chat history and the saved provider API keys, the app logs under `logs/`, and the top-level settings records -- was outside every existing target. Layout follows the official AnythingLLM documentation (docs.anythingllm.com, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `documents/` parsed-upload store, the `lancedb/` and `vector-cache/` derived vector stores, the `models/` weight store and the `plugins/` program tree stay out of scope. Fixtures plant dummies in the database, settings and log stores; the mutation check confirms the new database pair fails when the target wiring is broken, and `--only anythingllm` scans only these stores.

- New scan target: Cline (VS Code extension). The extension's global storage (`~/.config/Code/User/globalStorage/saoudrizwan.claude-dev`, plus the VSCodium and Code - Insiders roots) -- holding each task's records under `tasks/<task_id>/` (`api_conversation_history.json`, the full prompt/response transcript sent to the model, `ui_messages.json`, `context_history.json` and `task_metadata.json`), the task index under `state/`, the MCP server definitions in `settings/cline_mcp_settings.json` (whose env blocks can carry plaintext secrets), and the top-level state records including `secrets.json` -- was outside every existing target (the cline target covers the standalone CLI's `~/.cline` store, and the roo target covers the Roo Code fork's storage). Layout follows the Cline source and documentation (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `checkpoints/` shadow git repositories are working copies of project code and stay out of scope. Fixtures plant dummies in the state, task-conversation, MCP-settings and task-history stores; the mutation check confirms the new conversation pair fails when the target wiring is broken, and `--only clineext` scans only these stores.

- New scan target: Roo Code. The VS Code extension's global storage (`~/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline`, plus the VSCodium and Code - Insiders roots) -- holding each task's records under `tasks/<task_id>/` (`api_conversation_history.json`, the full prompt/response transcript sent to the model, `ui_messages.json` and `task_metadata.json`), the MCP server definitions in `settings/cline_mcp_settings.json` (whose env blocks can carry plaintext secrets), and the top-level state records -- was outside every existing target (the Kilo Code target covers the Kilo CLI's own XDG stores, not this extension storage). Layout follows the Roo Code source and documentation (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The per-task `checkpoints/` shadow git repositories are working copies of project code and stay out of scope. Fixtures plant dummies in the state, task-conversation and MCP-settings stores; the mutation check confirms the new conversation pair fails when the target wiring is broken, and `--only roo` scans only these stores.

- New scan target: Jan. `~/.local/share/Jan/data` -- the local-LLM desktop app Jan's Linux data folder (XDG_DATA_HOME), holding each chat thread under `threads/<thread_id>/` (`messages.jsonl` with the full prompt/response history plus `thread.json`), the app log under `logs/`, the assistant records under `assistants/` (whose settings can carry remote-provider configuration), and the top-level settings records -- was outside every existing target. Layout follows the official Jan documentation (docs.jan.ai, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `llamacpp/` and `mlx/` model stores, the `extensions/` program tree and the `files/` user-document store stay out of scope. Fixtures plant dummies in the settings, thread-messages and log stores; the mutation check confirms the new messages pair fails when the target wiring is broken, and `--only jan` scans only these stores.

- New scan target: LM Studio. `~/.lmstudio` -- the local-LLM desktop app's data root, holding the saved chats under `conversations/` (one JSON file per chat with the full prompt/response history), the saved load-time presets under `config-presets/`, and the top-level settings records (including the optional API token for the local server) -- was outside every existing target. Layout follows the official LM Studio documentation (lmstudio.ai, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `models/` weight store, the `bin/` and `extensions/` program trees and the `hub/` shared-preset cache stay out of scope. Fixtures plant dummies in the settings, conversation and preset stores; the mutation check confirms the new conversation pair fails when the target wiring is broken, and `--only lmstudio` scans only these stores.

- New scan target: Tabby (TabbyML). `~/.tabby` -- the self-hosted AI coding assistant's server root, holding `config.toml` (whose http model connection blocks can carry a plaintext `api_key` and whose repository entries' `git_url` values can embed credentials) and the daily event logs under `events/` (one JSON file per day, JSON Lines despite the extension, recording every completion and chat event with its full prompt and code segments) -- was outside every existing target. Layout follows the official Tabby documentation (tabby.tabbyml.com, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `models/` weight cache, the `repositories/` clones and the `index/` search index stay out of scope. Fixtures plant dummies in the config and events stores; the mutation check confirms the new events pair fails when the target wiring is broken, and `--only tabby` scans only these stores.

- New scan target: Zed. `~/.local/share/zed` -- the editor's Linux data directory, holding the native agent's conversation threads in `threads/threads.db` (a SQLite store whose threads table holds one, possibly zstd-compressed, JSON document per thread), the historical text threads under `conversations/`, and the process logs under `logs/` -- and the user settings under `~/.config/zed` -- `settings.json`, whose `context_servers` (MCP) entries can carry plaintext secrets in their env blocks -- were outside every existing target. Layout follows the Zed documentation and the zed source's paths crate (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. Threads stored compressed may not expose their text to a byte scan, which is a stated limitation. Fixtures plant dummies in the threads, conversation and settings stores; the mutation check confirms the new threads pair fails when the target wiring is broken, and `--only zed` scans only these stores.

- New scan target: Open Interpreter. `~/.openinterpreter` -- the current Rust tool's home, holding Codex-style session rollouts under `sessions/` and `archived_sessions/`, the `log/`, `shell_snapshots/` and `cache/` stores, and top-level records including `auth.json`, the plaintext credential store used when file storage is chosen, and `config.toml` -- and the legacy Python tool's `~/.config/open-interpreter` -- the `profiles/` files, whose llm section can carry an inline `api_key`, and the saved `conversations/` -- were outside every existing target (the Codex target covers only `~/.codex`). Layout follows the official Open Interpreter configuration documentation (openinterpreter.com, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the session, log, auth, profile and conversation stores; the mutation check confirms the new session pair fails when the target wiring is broken, and `--only openinterpreter` scans only these stores.

- New scan target: Augment Code (Auggie CLI). `~/.augment` -- `settings.json`, the user settings file whose `mcpServers` entries can carry plaintext secrets in env blocks and remote-server headers, and `session.json`, the authentication session store written by `auggie login` (access token and tenant URL), plus the saved-session and per-session task-state subtrees under the same directory -- was outside every existing target. Layout follows the official Augment documentation (docs.augmentcode.com, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `rules/`, `commands/` and `skills/` definition trees stay out of scope. Fixtures plant dummies in the settings, session, saved-session and task stores; the mutation check confirms the new saved-session pair fails when the target wiring is broken, and `--only augment` scans only these stores.

- New scan target: Kilo Code. `~/.local/share/kilo` -- `auth.json`, the plaintext provider credential store written by `/connect`, and `kilo.db`, the SQLite store of projects, sessions and messages, plus the `log/` and `storage/` trees -- and the global config under `~/.config/kilo` -- `kilo.json` / `kilo.jsonc`, whose provider and MCP entries can carry plaintext API keys, plus the legacy `opencode.json` name read in this directory -- were outside every existing target (the OpenCode target covers only OpenCode's own directories). Layout follows the official Kilo blog and documentation (blog.kilo.ai, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `worktree/` tree (agent worktrees of project code) stays out of scope. Fixtures plant dummies in the auth, database, log, storage and config stores; the mutation check confirms the new storage pair fails when the target wiring is broken, and `--only kilo` scans only these stores.

- New scan target: Fabric. `~/.config/fabric` -- the plaintext `.env` file where `fabric --setup` stores provider API keys, `config.yaml`, and the saved conversation records under `contexts/` and `sessions/` -- was outside every existing target. Layout follows the Fabric configuration documentation (danielmiessler/fabric, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `patterns/` and `strategies/` definition trees stay out of scope. Fixtures plant dummies in the .env and session stores; the mutation check confirms the new session pair fails when the target wiring is broken, and `--only fabric` scans only these stores.

- New scan target: Mods. `~/.config/mods` -- `mods.yml`, whose `apis` entries can carry a plaintext `api-key` per provider, plus the other top-level text records -- and `~/.cache/mods` -- the saved conversation message arrays under `conversations/` as JSON files, beside the `mods.db` SQLite metadata store -- were outside every existing target. Layout follows the mods source and architecture documentation (charmbracelet/mods, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the config and conversation stores; the mutation check confirms the new conversation pair fails when the target wiring is broken, and `--only mods` scans only these stores.

- New scan target: gptme. `~/.config/gptme` -- `config.toml`, whose `[env]` section can hold plaintext provider API keys, `config.local.toml`, the file the gptme documentation directs users to keep secrets in (the web UI setup wizard writes keys there), and `config.runtime.toml` -- and `~/.local/share/gptme` -- the conversation transcripts under `logs/<conversation-id>/` (`conversation.jsonl`, `branches/*.jsonl` and `events.jsonl`) plus top-level text records such as `user-memories.md` -- were outside every existing target. Layout follows the gptme documentation (gptme.org configuration and glossary pages, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `plugins/` definition tree stays out of scope. Fixtures plant dummies in the config, local-config and conversation stores; the mutation check confirms the new conversation pair fails when the target wiring is broken, and `--only gptme` scans only these stores.

- New scan target: Shell GPT. `~/.config/shell_gpt` -- `.sgptrc`, the runtime configuration file that stores the `OPENAI_API_KEY` prompted for on first run in plaintext (a suffix-less name, so it is named explicitly), and the other top-level text records -- was outside every existing target. Layout follows the shell_gpt documentation (PyPI `shell-gpt`, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `roles/` and `functions/` definition trees stay out of scope, and the chat cache defaults to `/tmp/shell_gpt/chat_cache`, outside the home tree. Fixtures plant dummies in the runtime config and a top-level chat record; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only shellgpt` scans only these stores.

- New scan target: Amazon Q Developer CLI (legacy). `~/.aws/amazonq` -- `db.sqlite`, the SQLite store whose conversations table holds the chat history and whose `auth_kv` table holds OAuth tokens (plus its `-wal`/`-shm` sidecars), `settings.json`, `mcp.json`, whose MCP server env blocks can hold plaintext secrets, the other top-level text records, and `.cli_bash_history`, the shell history written by releases 1.16.0-1.19.x -- was outside every existing target (the Kiro target covers only the successor's `~/.kiro`). Layout follows the amazon-q-developer-cli persistence references (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `shadow/` checkpoint repositories and the `agents/` / `cli-agents/` definition trees stay out of scope. Fixtures plant dummies in the database, shell-history and MCP stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only amazonq` scans only these stores.

- New scan target: OpenHands. `~/.openhands` -- `agent_settings.json`, the persisted agent spec whose LLM block can carry a plaintext API key, `cli_config.json`, `mcp.json`, whose MCP server env blocks can hold plaintext secrets, and the legacy `settings.json`, plus the conversation history under `conversations/` -- was outside every existing target. Layout follows the OpenHands CLI package documentation (PyPI `openhands`, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the agent settings, legacy settings and conversation stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only openhands` scans only these stores.

- New scan target: Kimi Code. `~/.kimi-code` -- `config.toml`, the user config whose provider entries can carry plaintext API keys, `tui.toml`, `mcp.json`, `session_index.jsonl`, the OAuth credential stores under `credentials/` (provider and MCP credentials), the session records under `sessions/` (`state.json` plus `agents/*/wire.jsonl` transcripts and per-session logs), the global diagnostic log under `logs/`, the per-workdir input histories under `user-history/`, and the derived SQLite session index under `database/` -- was outside every existing target. Layout follows the Kimi Code data-locations documentation (moonshotai.github.io/kimi-code, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `skills/` / `plugins/` definition trees, the `worktrees/` working copies, the `bin/` managed binaries and the `locks/` / `updates/` runtime state stay out of scope. Fixtures plant dummies in the config, credentials, sessions, log and user-history stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only kimi` scans only these stores.

- New scan target: Pi. `~/.pi/agent` -- `auth.json`, the credential store written by `/login` (plaintext provider API keys and OAuth tokens), `settings.json`, `models.json` / `models-store.json`, whose custom provider entries can carry an `apiKey`, `mcp.json`, `trust.json`, the `pi-debug.log` diagnostics log, and the JSONL session transcripts under `sessions/` -- was outside every existing target. Layout follows the Pi documentation (pi.dev/docs and the earendil-works/pi project docs, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `extensions/` / `skills/` / `prompts/` / `themes/` / `packages/` / `hooks/` / `tools/` / `commands/` definition trees and the `bin/` tree stay out of scope. Fixtures plant dummies in the auth, models, sessions and debug-log stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only pi` scans only these stores.

- New scan target: Mistral Vibe. `~/.vibe` -- `config.toml`, the user config whose provider entries can carry plaintext API keys, the `.env` file, the OIDC and MCP OAuth token stores (`oidc_tokens.json` / `mcp_oauth_tokens.json`), `auth_mechanism.json`, the `vibehistory` prompt history, and the session logs under `logs/` -- was outside every existing target. Layout follows the mistral-vibe source (`vibe/core/paths/_vibe_home.py` and `docs/reference/configuration.md` in github.com/mistralai/mistral-vibe, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is source-based. The `worktrees/`, `scratch/`, `plugin-data/` and `plugin-staging/` trees and the `skills/` / `tools/` / `plugins/` / `agents/` definition trees stay out of scope. Fixtures plant dummies in the config, .env, OIDC token, history and session-log stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only vibe` scans only these stores.

- New scan target: aichat. `~/.config/aichat` -- `config.yaml`, whose client entries carry plaintext `api_key` values, `messages.md`, the saved message history written by the `save` option, plus the session records under `sessions/` and the RAG definitions under `rags/` -- was outside every existing target. Layout follows the aichat source and config example (github.com/sigoden/aichat, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `roles/` and `agents/` definition trees stay out of scope. Fixtures plant dummies in the config, messages, sessions and rags stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only aichat` scans only these stores.

- New scan target: Factory Droid. `~/.factory` -- `config.json`, the bring-your-own-key model configuration that can carry plaintext provider API keys, `settings.json` / `settings.local.json`, and `mcp.json`, whose MCP server env blocks can hold plaintext secrets, plus the session records under `sessions/` (`<uuid>.settings.json` / `<uuid>.jsonl` pairs) and the `logs/` -- was outside every existing target. Layout follows the Factory documentation (docs.factory.com, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `droids/`, `commands/` and `skills/` definition trees stay out of scope. Fixtures plant dummies in the config, MCP, sessions and logs stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only factory` scans only these stores.

- New scan target: Cline. `~/.cline/data` -- `settings/providers.json`, the plaintext provider API key store written by `cline auth`, `settings/cline_mcp_settings.json`, whose MCP server env blocks can carry plaintext secrets, the session transcripts and checkpoints under `sessions/`, and the SQLite session store under `db/` -- was outside every existing target. Layout follows the official Cline CLI reference (docs.cline.bot, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `rules/`, `hooks/`, `skills/` and `workflows/` definition trees and the `worktrees/` scratch tree stay out of scope. Fixtures plant dummies in the providers, MCP settings, sessions and db stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only cline` scans only these stores.

- New scan target: llm CLI. `~/.config/io.datasette.llm` -- `keys.json`, the plaintext provider API key store written by `llm keys set`, and `logs.db`, the SQLite prompt / response log (which can contain secrets pasted into a prompt), plus the embeddings database and template / extra-model config files in the same directory -- was outside every existing target. Layout follows the llm documentation (llm.datasette.io, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in the keys.json and logs.db stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only llm` scans only these stores.

- New scan target: Crush. `~/.config/crush` -- the global config (`crushrc`, a Bash file whose provider / env setup can carry plaintext API keys, and the deprecated `crush.json`, whose provider entries can also carry an `api_key`) -- and `~/.local/share/crush` -- the plaintext `crush.json` state file where `crush login` saves its sign-in tokens -- were outside every existing target. Layout follows the Crush documentation (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. Per-project session databases live in each project's `.crush/` directory, outside the home tree, and the `skills/` definition tree stays out of scope. Fixtures plant dummies in the config crush.json, crushrc and data crush.json stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only crush` scans only these stores.

- New scan target: Qwen Code. `~/.qwen` -- the user settings (`settings.json`, whose modelProviders / env / mcpServers entries can carry plaintext API keys), the saved OAuth sign-in (`oauth_creds.json`), the API-key file (`.env`, a name with no suffix a suffix-based filter could match), and the per-project session / memory records under `projects/` -- was outside every existing target (the gemini target looks at `~/.gemini` only). Layout follows the Qwen Code documentation (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `agents/`, `commands/` and `skills/` definition trees stay out of scope. Fixtures plant dummies in the settings, OAuth, .env and projects stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only qwen` scans only these stores.

- New scan target: Amp. `~/.config/amp` -- the user settings (`settings.json` / `settings.jsonc`), whose `amp.mcpServers` definitions can carry plaintext secrets in their env blocks and remote-server headers -- and `~/.local/share/amp` -- the plaintext `secrets.json` saved sign-in written by `amp login`, plus the `threads/` session records -- were outside every existing target. Layout follows the Amp documentation (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `skills/` definition tree stays out of scope. Fixtures plant dummies in the settings, secrets and threads stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only amp` scans only these stores.

- New scan target: Goose. `~/.config/goose` -- the global `config.yaml` (provider / model settings plus extension definitions whose env blocks can carry plaintext secrets), the plaintext `secrets.yaml` fallback used when no OS keyring is available, and the `chatgpt_codex/` OAuth token store -- and `~/.local/share/goose` -- the `sessions/` store (including `sessions.db`, the SQLite session store used since Goose 1.10) and the `logs/` -- were outside every existing target. Layout follows the Goose documentation (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `scheduled_recipes/` definition tree stays out of scope. Fixtures plant dummies in the config, secrets, sessions and logs stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only goose` scans only these stores.

- New scan target: Windsurf (Devin Desktop). `~/.codeium/windsurf` -- the Cascade conversation history under `cascade/` (protobuf `.pb` files), the auto-generated memories and global rules under `memories/`, and `mcp_config.json`, whose MCP server env blocks can carry plaintext secrets -- was outside every existing target. Layout follows the Windsurf / Devin Desktop documentation and troubleshooting references (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `skills/`, `global_workflows/` and hooks definition trees stay out of scope. Fixtures plant dummies in the cascade, memories and MCP config stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only windsurf` scans only these stores.

- New scan target: Kiro CLI. `~/.kiro` -- the session records under `sessions/` (the CLI store `sessions/cli/`, holding one .json + .jsonl + .history set per session, and the v3 engine's per-session directories) and the global settings under `settings/` (including `mcp.json`, whose MCP server env blocks can carry plaintext secrets) -- was outside every existing target. Layout follows the Kiro documentation and session-storage references (verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `agents/`, `hooks/`, `powers/`, `steering/` and `skills/` definition trees and the encrypted `secrets/` store stay out of scope. Fixtures plant dummies in the sessions and settings stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only kiro` scans only these stores.

- New scan target: Muse CLI. `~/.copilot` -- the top-level records (including `config.json`, the automatically managed application state that holds authentication, `mcp-config.json`, whose MCP server env blocks can carry plaintext secrets, and `session-store.db`, the SQLite cross-session store), plus the `session-state/` session event logs, the `logs/` process logs and the `command-history-state/` store -- was outside every existing target. Layout follows the official Copilot CLI configuration directory reference (docs.github.com, verified 2026-12-08); no local install existed on the measured machines, so the fixture layout is documentation-based. The `agents/` and `installed-plugins/` definition trees stay out of scope. Fixtures plant dummies in the MCP config, session store, session-state and logs stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only copilot` scans only these stores.

- New scan target: Hugging Face. The hub library / CLI stores the active access token in plaintext in `~/.cache/huggingface/token` (HF_HOME/token when HF_HOME is set) and named tokens in `~/.cache/huggingface/stored_tokens` beside it -- both loose credential files outside every existing target. The rest of the cache (models, datasets, `xet/` transfer state) is bulk data, not records, so it stays out of scope. Layout follows the huggingface_hub token-storage documentation (verified 2026-12-08); no token file was present on the measured machines, so the fixture layout is documentation-based. Fixtures plant dummies in both files; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only huggingface` scans only those files.

- New scan target: Modal, plus a Modal token pattern. The Modal CLI stores the workspace token ID and token secret in plaintext in `~/.modal.toml`, a loose home-root file outside every existing target (measured on a real install, 2026-12-08). Both halves are exactly 25 characters (`ak-` / `as-` plus 22 alphanumeric characters), and the new `modal_token` pattern matches that exact shape. Fixtures plant dummies in a fixture `~/.modal.toml`; the mutation check confirms the new pair fails when the pattern or the target wiring is broken, and `--only modal` scans only that file.

- New scan target: Continue. `~/.continue` -- the global config (`config.yaml` and the legacy `config.json`, whose model entries can carry plaintext `apiKey` values), the `.env` secrets file, the session records under `sessions/`, and the event records under `dev_data/` (JSONL event files and the SQLite event store) -- was outside every existing target. Layout follows the official Continue documentation (verified 2026-12-08); the `index/` codebase-index tree holds code, not session records, so it stays out of scope. Fixtures plant dummies in the config, `.env`, session and dev-data stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only continue` scans only these stores.

- New scan target: OpenCode. The data directory `~/.local/share/opencode` (top-level databases and text records, including `auth.json` -- the plaintext provider credential store -- and `opencode.db`, the SQLite store of projects, sessions and messages, which in OpenCode 2 also holds the credentials; plus the `log/`, `storage/` and `project/` trees) and the global config under `~/.config/opencode` (`opencode.json` / `opencode.jsonc`, whose provider entries can carry an `apiKey`, and `service.json`) were outside every existing target. Layout follows the official OpenCode documentation (verified 2026-12-08); `snapshot/` holds git snapshots of project code, not session records, so it stays out of scope. Fixtures plant dummies in the data and config stores; the mutation check confirms the new pairs fail when the target wiring is broken, and `--only opencode` scans only these stores.

- Two new detection patterns: Twitter bearer
  tokens (22 `A` characters followed by 80 to
  100 alphanumeric / `%` characters, only
  behind a `twitter` identifier and an
  assignment separator; a bare token string is
  intentionally not matched) and Facebook page
  access tokens (`EAA` plus `C` or `M` and 100
  or more alphanumeric characters). Both
  formats follow gitleaks' published rules;
  the existing Twitter patterns cover only
  the API secret and access token forms, and
  the existing Facebook pattern covers only
  the user access token form. Fixtures plant
  dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when
  each pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: PrivateAI API
  tokens (exactly 32 lowercase alphanumeric
  characters, only behind a `privateai` /
  `private_ai` / `private-ai` identifier and an
  assignment separator; a bare 32-character
  string is intentionally not matched) and
  New York Times API access tokens (exactly 32
  characters of `[a-z0-9=_-]`, only behind a
  `nytimes` identifier and an assignment
  separator; a bare 32-character string is
  intentionally not matched). Both formats
  follow gitleaks' published rules and neither
  service had a pattern before. Fixtures plant
  dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when
  each pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Webflow API
  tokens (exactly 64 lowercase hex characters,
  only behind a `webflow` identifier and an
  assignment separator; a bare 64-hex string is
  intentionally not matched) and Todoist API
  tokens (exactly 40 lowercase hex characters,
  only behind a `todoist` identifier and an
  assignment separator; a bare 40-hex string is
  intentionally not matched). Neither service
  had a pattern before. Fixtures plant dummies
  in a Codex rollout; the mutation check
  confirms only the new pairs fail when each
  pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Vercel access
  tokens (exactly 24 alphanumeric characters,
  only behind a `vercel` identifier and an
  assignment separator, as fixed by the
  TruffleHog Vercel token detector; a bare
  24-character string is intentionally not
  matched) and Railway API tokens (a UUID,
  only behind a `railway` identifier and an
  assignment separator; a bare UUID is
  intentionally not matched). Neither service
  had a pattern before. Fixtures plant dummies
  in a Codex rollout; the mutation check
  confirms only the new pairs fail when each
  pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Finicity client
  secrets (exactly 20 lowercase alphanumeric
  characters, only behind a `finicity` identifier
  and an assignment separator, as fixed by the
  gitleaks finicity-client-secret rule; the
  existing Finicity pattern covers only the
  32-hex API token form) and Twitter access
  tokens (15 to 25 digits, a hyphen and 20 to
  40 alphanumeric characters, only behind a
  `twitter` identifier and an assignment separator,
  as fixed by the gitleaks twitter-access-token
  rule; the existing Twitter pattern covers only
  the 50-character API secret form). Fixtures
  plant dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when
  each pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Iterable API
  keys (exactly 32 lowercase hex characters,
  only behind an `iterable` identifier and an
  assignment separator, as shown by Iterable's
  API key documentation examples; a bare hex
  string is intentionally not matched) and
  Alchemy API keys (the current `alcht_...`
  dashboard form plus a long alphanumeric
  body; the older bare 32-character form is
  intentionally not matched). Fixtures plant
  dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when
  each pattern is broken, and bare / short /
  wrong-identifier forms do not fire while
  the canonical forms do.

- Two new detection patterns: AWS Bedrock
  short-lived API keys (`bedrock-api-key-...`
  plus a long base64 body, as fixed by the
  gitleaks aws-amazon-bedrock-api-key-short-lived
  rule; the existing Bedrock pattern covers
  only the long-lived `ABSK...` form) and
  Mailgun webhook signing keys (exactly 32
  characters of `[a-h0-9]`, a hyphen, 8 and 8
  more of the same, only behind a `mailgun`
  identifier and an assignment separator, as
  fixed by the gitleaks mailgun-signing-key
  rule; the existing Mailgun pattern covers
  only the `key-...` private API key form).
  Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new
  pairs fail when each pattern is broken, and
  short / bare / wrong-identifier forms do
  not fire while the canonical forms do.

- Two new detection patterns: Plaid API
  tokens (`access-sandbox-...` /
  `access-development-...` /
  `access-production-...` plus a UUID body,
  as fixed by the gitleaks plaid-api-token
  rule; the existing Plaid pattern covers
  only the 30-character secret key) and
  Sumo Logic access IDs (`su` plus exactly
  12 alphanumeric characters, only behind a
  `sumo` / `sumologic` identifier and an
  assignment separator, as fixed by the
  gitleaks sumologic-access-id rule; the
  existing Sumo Logic pattern covers only
  the 64-character access token). Fixtures
  plant dummies in a Codex rollout; the
  mutation check confirms only the new
  pairs fail when each pattern is broken,
  and wrong-environment / short / bare
  forms do not fire while the canonical
  forms do.

- Two new detection patterns: AWS Bedrock
  long-lived API keys (`ABSK...` plus 109 to
  269 base64 characters and optional padding,
  as fixed by the gitleaks
  aws-amazon-bedrock-api-key-long-lived rule;
  the existing AWS pattern covers only
  `AKIA...` / `ASIA...` access key IDs) and
  GitLab runner registration tokens
  (`GR1348941...` plus exactly 20 word /
  hyphen characters, as fixed by the gitleaks
  gitlab-rrt rule; the existing GitLab
  patterns cover the gl-prefixed forms and
  `glrt-` runner authentication tokens only).
  Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new
  pairs fail when each pattern is broken, and
  short / long / wrong-prefix forms do not
  fire while the canonical forms do.

- Two new detection patterns: GitLab feature
  flag client tokens (`glffct-...` plus exactly
  20 word / hyphen characters, as fixed by the
  gitleaks gitlab-feature-flag-client-token
  rule; the existing GitLab patterns cover the
  other gl-prefixed forms only) and Settlemint
  service access tokens (`sm_sat_...` plus
  exactly 16 alphanumeric characters, as fixed
  by the gitleaks
  settlemint-service-access-token rule; the
  existing Settlemint patterns cover only the
  `sm_aat_` application and `sm_pat_` personal
  forms). Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only
  the new pairs fail when each pattern is
  broken, and short / long / wrong-prefix forms
  do not fire while the canonical forms do.

- Two new detection patterns: GitLab session
  cookies (`_gitlab_session=...` plus exactly
  32 lowercase alphanumeric characters, as
  fixed by the gitleaks gitlab-session-cookie
  rule; the existing GitLab patterns cover
  token prefixes only, never cookies) and
  Settlemint personal access tokens
  (`sm_pat_...` plus exactly 16 alphanumeric
  characters, as fixed by the gitleaks
  settlemint-personal-access-token rule; the
  existing Settlemint pattern covers only the
  `sm_aat_` application form). Fixtures plant
  dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when
  each pattern is broken, and short / long /
  wrong-prefix forms do not fire while the
  canonical forms do.

- Two new detection patterns: GitLab Kubernetes
  Agent tokens (`glagent-...` plus exactly 50
  word / hyphen / underscore characters, as
  fixed by the gitleaks
  gitlab-kubernetes-agent-token rule; the
  existing GitLab patterns cover the glpat- /
  glrt- / gldt- / glsoat- / gloas- / glcbt- /
  glft- / glptt- forms only) and Settlemint application
  access tokens (`sm_aat_...` plus exactly 16
  alphanumeric characters, as fixed by the
  gitleaks settlemint-application-access-token
  rule; no Settlemint pattern existed before).
  Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new
  pairs fail when each pattern is broken, and
  short / wrong-prefix forms do not fire while
  the canonical forms do.

- Two new detection patterns: GitLab pipeline
  trigger tokens (`glptt-...` plus exactly 40
  lowercase hex characters, as fixed by the
  gitleaks gitlab-ptt rule; the existing GitLab
  patterns cover the glpat- / glrt- / gldt- /
  glsoat- / gloas- / glcbt- / glft- forms only)
  and JFrog identity tokens (exactly 64
  lowercase alphanumeric characters, only
  behind a `jfrog` / `artifactory` identifier
  and an assignment separator, as fixed by the
  gitleaks jfrog-identity-token rule; the
  existing JFrog pattern covers only the
  73-character API key form). Fixtures plant
  dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when
  each pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Bugsnag API keys
  (exactly 32 lowercase hex characters, only
  behind a `bugsnag` identifier and an
  assignment separator, as fixed by the
  gitleaks bugsnag-api-key rule and Bugsnag's
  own documented 32-hex example key) and
  Rollbar access tokens (the legacy / v1 form
  of exactly 32 lowercase hex characters, only
  behind a `rollbar` identifier and an
  assignment separator, as fixed by the
  gitleaks rollbar-access-token rule; the
  longer v2 form is intentionally not
  matched). Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only
  the new pairs fail when each pattern is
  broken, and bare / short / wrong-identifier
  forms do not fire while the canonical forms
  do.

- Two new detection patterns: Heroku API keys
  in the original v1 format (a bare UUID, only
  behind a `heroku` identifier and an
  assignment separator, as fixed by the
  gitleaks heroku-api-key rule; the existing
  pattern covers only the `HRKU-AA...` v2
  form) and Linear client secrets (exactly 32
  lowercase hex characters, only behind a
  `linear` identifier and an assignment
  separator, as fixed by the gitleaks
  linear-client-secret rule; the existing
  pattern covers only the `lin_api_...` API
  key form). Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only
  the new pairs fail when each pattern is
  broken, and bare / short / wrong-identifier
  forms do not fire while the canonical forms
  do.


- Two new detection patterns: 1Password secret
  keys (`A3-` plus hyphen-separated uppercase
  alphanumeric segments of 6, 11 (or 6+5), 5, 5
  and 5 characters, as fixed by the gitleaks
  1password-secret-key rule; the existing
  pattern covers only the `ops_...`
  service-account token) and Adafruit API keys
  (exactly 32 lowercase alphanumeric /
  underscore / hyphen characters, only behind
  an `adafruit` identifier and an assignment
  separator, as fixed by the gitleaks
  adafruit-api-key rule; the existing pattern
  covers only the `aio_...` IO key form).
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Cloudflare Origin
  CA keys (`v1.0-` plus exactly 24 lowercase hex
  characters, a hyphen and exactly 146 lowercase
  hex characters, as fixed by the gitleaks
  cloudflare-origin-ca-key rule; the existing
  patterns cover only the `cfk_...` / `cfut_...` /
  `cfat_...` / `cfoat_...` API tokens and the
  semi-generic Global API key) and New Relic
  Insights insert keys (`NRII-` plus exactly 32
  lowercase alphanumeric / hyphen characters, as
  fixed by the gitleaks new-relic-insert-key rule;
  the existing patterns cover only the `NRAK-`
  user API key and the `NRJS-` browser token).
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and short /
  wrong-prefix forms do not fire while the
  canonical forms do.

- Two new detection patterns: Asana client
  secrets (exactly 32 lowercase alphanumeric
  characters, only behind an `asana` identifier
  and an assignment separator, as fixed by the
  gitleaks asana-client-secret rule; the existing
  pattern covers only the `1/...` personal access
  token form) and Alibaba Cloud secret keys
  (exactly 30 lowercase alphanumeric characters,
  only behind an `alibaba` identifier and an
  assignment separator, as fixed by the gitleaks
  alibaba-secret-key rule; the existing pattern
  covers only the `LTAI...` AccessKey ID form).
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Discord client
  secrets (exactly 32 extended alphanumeric
  characters, only behind a `discord` identifier
  and an assignment separator, as fixed by the
  gitleaks discord-client-secret rule; the existing
  pattern covers only the three-segment bot token
  form) and Cloudflare Global API keys (exactly 37
  lowercase hex characters, only behind a
  `cloudflare` identifier and an assignment
  separator, as fixed by the gitleaks
  cloudflare-global-api-key rule; the existing
  pattern covers only the prefixed `cfk_` / `cfut_`
  / `cfat_` / `cfoat_` token forms). Fixtures plant
  dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each
  pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Twitter API
  secrets (exactly 50 alphanumeric characters, only
  behind a `twitter` identifier and an assignment
  separator, as fixed by the gitleaks
  twitter-api-secret rule) and Contentful delivery
  API tokens (exactly 43 characters of
  `[a-z0-9\-_=]`, only behind a `contentful`
  identifier and an assignment separator, as fixed
  by the gitleaks contentful-delivery-api-token
  rule; the existing pattern covers only the
  `CFPAT-` personal access token form). Fixtures
  plant dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when each
  pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Dropbox long-lived
  API tokens (11 alphanumeric characters, the fixed
  `AAAAAAAAAA` marker and 43 characters of
  `[a-z0-9\-_=]`, only behind a `dropbox` identifier
  and an assignment separator, as fixed by the
  gitleaks dropbox-long-lived-api-token rule; the
  existing pattern covers only the `sl.` short-lived
  form) and Bitbucket client secrets (exactly 64
  extended alphanumeric characters, only behind a
  `bitbucket` identifier and an assignment
  separator, as fixed by the gitleaks
  bitbucket-client-secret rule; the existing
  bitbucket pattern covers only the ATBB / ATCT
  prefixed forms, and the 32-character client ID is
  an identifier and is not matched). Fixtures plant
  dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each pattern
  is broken, and bare / short / wrong-identifier
  forms do not fire while the canonical forms do.

- Two new detection patterns: Bittrex access
  tokens (exactly 32 alphanumeric characters, only
  behind a `bittrex` identifier and an assignment
  separator, as fixed by the gitleaks
  bittrex-access-token rule; the gitleaks
  bittrex-secret-key rule uses the same shape, so
  one pattern covers both halves of the pair) and
  Looker client secrets (exactly 24 alphanumeric
  characters, only behind a `looker` identifier and
  an assignment separator, as fixed by the gitleaks
  looker-client-secret rule; the 20-character
  Looker client ID is an identifier and is not
  matched). Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and
  bare / short / wrong-identifier forms do not fire
  while the canonical forms do.

- Two new detection patterns: FreshBooks access
  tokens (exactly 64 lowercase alphanumeric
  characters, only behind a `freshbooks` identifier
  and an assignment separator, as fixed by the
  gitleaks freshbooks-access-token rule) and KuCoin
  secret keys (a UUID, only behind a `kucoin`
  identifier and an assignment separator, as fixed
  by the gitleaks kucoin-secret-key rule; the
  existing KuCoin pattern covers only the 24-hex
  access token form). Fixtures plant dummies in a
  Codex rollout; the mutation check confirms only
  the new pairs fail when each pattern is broken,
  and bare / short / wrong-identifier forms do not
  fire while the canonical forms do.

- Two new detection patterns: JFrog API keys
  (exactly 73 alphanumeric characters, only behind a
  `jfrog` identifier and an assignment separator, as
  fixed by the gitleaks jfrog-api-key rule; the
  existing Artifactory patterns cover only the
  `AKCp...` and `cmVmd...` forms) and KuCoin access
  tokens (exactly 24 lowercase hex characters, only
  behind a `kucoin` identifier and an assignment
  separator, as fixed by the gitleaks
  kucoin-access-token rule). Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and bare / short / wrong-identifier forms
  do not fire while the canonical forms do.

- Two new detection patterns: Trello access tokens
  (exactly 32 alphanumeric / hyphen characters, only
  behind a `trello` identifier and an assignment
  separator, as fixed by the gitleaks
  trello-access-token rule) and Squarespace access
  tokens (a UUID, only behind a `squarespace`
  identifier and an assignment separator, as fixed by
  the gitleaks squarespace-access-token rule).
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: DigitalOcean OAuth
  refresh tokens (`dor_v1_` plus exactly 64 lowercase
  hex characters, as fixed by the gitleaks
  digitalocean-refresh-token rule; the existing
  pattern covers only the `dop_v1_` personal access
  token form) and Artifactory reference tokens
  (`cmVmd` plus exactly 59 alphanumeric characters,
  as fixed by the gitleaks
  artifactory-reference-token rule; the existing
  pattern covers only the `AKCp...` API-key form).
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and short /
  wrong-prefix forms do not fire while the canonical
  forms do.

- Two new detection patterns: Beamer API tokens
  (`b_` plus exactly 44 lowercase alphanumeric /
  `=` / `_` / `-` characters, only behind a
  `beamer` identifier and an assignment separator,
  as fixed by the gitleaks beamer-api-token rule)
  and Yandex API keys (`AQVN` plus 35 to 38 word /
  hyphen characters, only behind a `yandex`
  identifier and an assignment separator, as fixed
  by the gitleaks yandex-api-key rule). Fixtures
  plant dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when each
  pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: LinkedIn client
  secrets (exactly 16 alphanumeric characters, only
  behind a `linkedin` / `linked_in` / `linked-in`
  identifier and an assignment separator, as fixed
  by the gitleaks linkedin-client-secret rule; the
  14-character client ID is an identifier and is
  intentionally not matched) and Facebook app
  secrets (exactly 32 lowercase hex characters, only
  behind a `facebook` identifier and an assignment
  separator, as fixed by the gitleaks facebook-secret
  rule). Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new pairs
  fail when each pattern is broken, and bare /
  short / wrong-identifier forms do not fire while
  the canonical forms do.

- Two new detection patterns: OpenShift user tokens
  (a `sha256~` prefix plus exactly 43 word / hyphen
  characters, as fixed by the gitleaks
  openshift-user-token rule) and Azure AD client
  secrets (three word / tilde / dot characters, a
  digit, the `Q~` marker and 31 to 34 word / tilde /
  dot / hyphen characters, as fixed by the gitleaks
  azure-ad-client-secret rule). Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and short / wrong-marker forms do not fire
  while the canonical forms do.

- Two new detection patterns: Authress service
  client access keys (a `sc_` / `ext_` / `scauth_` /
  `authress_` prefixed client segment, a short key-id
  segment, an `acc_` account segment and a long
  signature segment, joined by dots, as fixed by the
  gitleaks authress-service-client-access-key rule)
  and DroneCI access tokens (exactly 32 alphanumeric
  characters, only behind a `droneci` identifier and
  an assignment separator, as fixed by the gitleaks
  droneci-access-token rule). Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and bare / short / wrong-segment forms do
  not fire while the canonical forms do.

- Two new detection patterns: Intra42 client secrets
  (the fixed `s-s4t2ud-` / `s-s4t2af-` prefix plus
  exactly 64 hex characters, as fixed by the gitleaks
  intra42-client-secret rule) and Finicity API tokens
  (exactly 32 lowercase hex characters, only behind a
  `finicity` identifier and an assignment separator,
  as fixed by the gitleaks finicity-api-token rule).
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail when
  each pattern is broken, and bare / short /
  wrong-prefix forms do not fire while the canonical
  forms do.

- Two new detection patterns: Plaid secret keys
  (exactly 30 alphanumeric characters, only behind a
  `plaid` identifier and an assignment separator, as
  fixed by the gitleaks plaid-secret rule; the
  24-character Plaid client ID is an identifier and
  is intentionally not matched) and Travis CI access
  tokens (exactly 22 alphanumeric characters, only
  behind a `travis` identifier and an assignment
  separator, as fixed by the gitleaks
  travisci-access-token rule). Fixtures plant
  dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each
  pattern is broken, and bare / short forms do not
  fire while the canonical forms do.

- Two new detection patterns: ClickHouse Cloud API
  secret keys (the fixed `4b1d` prefix plus exactly
  38 alphanumeric characters, as fixed by the
  gitleaks clickhouse-cloud-api-secret-key rule) and
  MaxMind license keys (a 6-character alphanumeric
  segment, an underscore, a 29-character segment and
  the fixed `_mmk` suffix, as fixed by the gitleaks
  maxmind-license-key rule). Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and short / wrong-prefix / wrong-suffix
  forms do not fire while the canonical forms do.

- Two new detection patterns: OneSignal API keys
  (the current v2 format `os_v2_app_...` /
  `os_v2_org_...` plus a long alphanumeric body, as
  shown in OneSignal's Keys & IDs documentation; the
  legacy bare-UUID REST key form is intentionally
  not matched) and Sidekiq contribsys credentials
  in gem-server URLs (two 8-character lowercase hex
  segments joined by a colon as the userinfo of a
  `gems.contribsys.com` / `enterprise.contribsys.com`
  URL, as fixed by the gitleaks sidekiq-sensitive-url
  rule; a bare hex pair is intentionally not
  matched). Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and
  short / wrong-prefix / bare forms do not fire
  while the canonical forms do.

- Two new detection patterns: Kraken API keys
  (80 to 90 base64-like characters with no service
  prefix, semi-generic behind a `kraken` identifier
  and an assignment separator, as fixed by the
  gitleaks kraken-access-token rule) and Sumo Logic
  access tokens (exactly 64 lowercase alphanumeric
  characters with no service prefix, semi-generic
  behind a `sumo` / `sumologic` identifier and an
  assignment separator, as fixed by the gitleaks
  sumologic-access-token rule). Bare strings are
  intentionally not matched for both. Fixtures
  plant dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when each
  pattern is broken, and bare / short /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Bitwarden Secrets
  Manager machine-account access tokens (`0.` plus
  a UUID, a dot, a long alphanumeric client-secret
  segment, a colon and a base64 encryption-key
  segment, as shown in Bitwarden's official
  access-token example) and Jenkins API tokens
  (the modern shape is `11` plus exactly 32
  lowercase hex characters with no service prefix,
  semi-generic behind a `jenkins` identifier and
  an assignment separator). Bare 34-hex strings
  are intentionally not matched for Jenkins.
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and truncated /
  bare / wrong-identifier forms do not fire while
  the canonical forms do.

- Two new detection patterns: Confluent secret
  keys (exactly 64 alphanumeric characters with no
  fixed prefix, semi-generic behind a `confluent`
  identifier and an assignment separator, as fixed
  by the gitleaks confluent-secret-key rule; the
  companion 16-character API key body is too short
  to match on its own and stays out of scope) and
  New Relic browser API tokens (`NRJS-` plus
  exactly 19 lowercase hex characters, as fixed by
  the gitleaks new-relic-browser-api-token rule;
  the existing pattern covered only the `NRAK-`
  user API key form). Bare strings are
  intentionally not matched for Confluent. Fixtures
  plant dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when each
  pattern is broken, and short / bare /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: Coinbase access
  tokens (exactly 64 characters of [a-z0-9_-] with
  no fixed prefix, semi-generic behind a `coinbase`
  identifier and an assignment separator, as fixed
  by the gitleaks coinbase-access-token rule) and
  Gitter access tokens (exactly 40 characters of
  [a-z0-9_-] with no fixed prefix, semi-generic
  behind a `gitter` identifier and an assignment
  separator, as fixed by the gitleaks
  gitter-access-token rule). Bare strings are
  intentionally not matched. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and short / bare / wrong-identifier forms
  do not fire while the canonical forms do.

- Two new detection patterns: Cisco Meraki API
  keys (exactly 40 lowercase hex characters with
  no fixed prefix, semi-generic behind a `meraki`
  identifier and an assignment separator, as
  fixed by the gitleaks cisco-meraki-api-key rule)
  and WakaTime API keys (a `waka_` prefix plus a
  UUID body, as fixed by WakaTime's own key
  validation; the bare legacy UUID form is
  intentionally not matched). Bare strings are
  intentionally not matched for Meraki. Fixtures
  plant dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when
  each pattern is broken, and short / bare /
  wrong-identifier forms do not fire while the
  canonical forms do.

- Two new detection patterns: MessageBird access
  keys (exactly 25 lowercase alphanumeric characters
  with no fixed prefix, semi-generic behind a
  `messagebird` identifier and an assignment
  separator, as fixed by the gitleaks
  messagebird-api-token rule) and Flickr access
  tokens (exactly 32 lowercase alphanumeric
  characters with no fixed prefix, semi-generic
  behind a `flickr` identifier and an assignment
  separator, as fixed by the gitleaks
  flickr-access-token rule). Bare strings are
  intentionally not matched. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and short / bare / wrong-identifier forms
  do not fire while the canonical forms do.

- Two new detection patterns: Finnhub access tokens
  (exactly 20 lowercase alphanumeric characters with
  no fixed prefix, semi-generic behind a `finnhub`
  identifier and an assignment separator, as fixed by
  the gitleaks finnhub-access-token rule) and Twitch
  API tokens (exactly 30 lowercase alphanumeric
  characters with no fixed prefix, semi-generic
  behind a `twitch` identifier and an assignment
  separator, as fixed by the gitleaks
  twitch-api-token rule). Bare strings are
  intentionally not matched. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and short / bare / wrong-identifier forms
  do not fire while the canonical forms do.

- Two new detection patterns: Ably API keys
  (an `<app id>.<key id>:<key value>` triple with
  6-character URL-safe ID segments and a long URL-safe
  secret, as fixed by Ably's REST API token request
  spec) and Lob secret API keys (`live_...` /
  `test_...` plus exactly 35 lowercase hex characters,
  as shown by the full test-key example in Lob's own
  OpenAPI document; the publishable `[env]_pub...`
  forms are intentionally not matched). Fixtures
  plant dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when each
  pattern is broken, and short / publishable /
  missing-segment forms do not fire while the
  canonical forms do.

- Two new detection patterns: ImageKit private API keys
  (`private_...` plus 20 or more alphanumeric characters;
  ImageKit's API-keys documentation states the private
  key always starts with `private_`, and the client-safe
  `public_...` form is intentionally not matched) and
  Postmark API tokens (a bare UUID with no fixed prefix,
  semi-generic behind a `postmark` identifier and an
  assignment separator, as shown by the UUID example in
  Postmark's own documentation). Bare UUIDs are
  intentionally not matched. Fixtures plant dummies in
  a Codex rollout; the mutation check confirms only
  the new pairs fail when each pattern is broken, and
  short / bare / public forms do not fire while the
  canonical forms do.

- Two new detection patterns: Etsy access tokens
  (exactly 24 lowercase alphanumeric characters with
  no fixed prefix, semi-generic behind an `etsy`
  identifier and an assignment separator, as fixed by
  the gitleaks etsy-access-token rule) and Mattermost
  access tokens (exactly 26 lowercase alphanumeric
  characters with no fixed prefix, semi-generic behind
  a `mattermost` identifier and an assignment
  separator, as fixed by the gitleaks
  mattermost-access-token rule). Bare strings are
  intentionally not matched. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and short / bare forms do not fire while
  the canonical forms do.
- Two new detection patterns: Klaviyo private API keys
  (`pk_...` plus exactly 34 lowercase hex characters,
  or a 6-character account segment, an underscore and
  exactly 34 lowercase hex characters, as fixed by
  Klaviyo's account-security help; the ClickUp `pk_`
  form is a different shape) and Braze REST API keys
  (a bare UUID with no fixed prefix, semi-generic
  behind a `braze` identifier and an assignment
  separator, as shown in Braze's API documentation).
  Bare UUIDs are intentionally not matched. Fixtures
  plant dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each pattern
  is broken, and short / bare forms do not fire while
  the canonical forms do.

- Two new detection patterns: PagerDuty API tokens
  (exactly 20 word / hyphen characters with no fixed
  prefix, semi-generic behind a `pagerduty` identifier
  and an assignment separator, as in the gitleaks
  pagerduty-api-token rule) and Algolia API keys
  (exactly 32 lowercase hex characters with no fixed
  prefix, semi-generic behind an `algolia` identifier
  and an assignment separator, as in the gitleaks
  algolia-api-key rule). Bare 20-character strings
  and bare hex strings are intentionally not matched.
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and short / bare forms
  do not fire while the canonical forms do.

- Two new detection patterns: Fastly API tokens
  (exactly 32 word / hyphen characters with no fixed
  prefix, semi-generic behind a `fastly` identifier
  and an assignment separator, as in the gitleaks
  fastly-api-token rule) and Zendesk API tokens
  (exactly 40 lowercase hex characters with no fixed
  prefix, semi-generic behind a `zendesk` identifier
  and an assignment separator, as in the gitleaks
  zendesk-secret-key rule). Bare 32-character strings
  and bare hex strings are intentionally not matched.
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and short / bare forms
  do not fire while the canonical forms do.

- Two new detection patterns: GitLab incoming mail
  tokens (`glimt-` plus exactly 25 word / hyphen
  characters; the gitleaks gitlab-incoming-mail-token
  rule fixes that shape; the existing GitLab patterns
  covered only the glpat- / glrt- / gldt- / glsoat- /
  gloas- / glcbt- / glft- forms) and Cohere API tokens
  (exactly 40 alphanumeric characters with no fixed
  prefix, semi-generic behind a `cohere` /
  `co_api_key` identifier and an assignment
  separator, as in the gitleaks cohere-api-token
  rule). Bare 40-character strings are intentionally
  not matched. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and
  short / bare forms do not fire while the canonical
  forms do.

- Two new detection patterns: Opsgenie API keys
  (a bare UUID with no fixed prefix, so the pattern
  is semi-generic like the Scaleway one: it only
  fires behind an `opsgenie` identifier and an
  assignment separator; the gitleaks
  opsgenie-api-key rule uses the same
  identifier-gated UUID shape) and Toggl Track API
  tokens (exactly 32 lowercase hex characters with
  no fixed prefix, semi-generic behind a `toggl`
  identifier and an assignment separator, as in
  the gitleaks toggl-api-token rule). Bare UUIDs
  and bare hex strings are intentionally not
  matched. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and
  bare forms do not fire while the canonical
  identifier-gated forms do.

- Two new detection patterns: Snyk API tokens and
  Codecov access tokens (both are bare UUIDs with
  no fixed prefix, so the patterns are semi-generic
  like the Scaleway one: each only fires behind a
  `snyk` / `codecov` identifier and an assignment
  separator; the gitleaks snyk-api-token and
  codecov-access-token rules use the same
  identifier-gated UUID shape). Bare UUIDs are
  intentionally not matched. Fixtures plant
  dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each
  pattern is broken, and bare UUIDs do not fire
  while the canonical identifier-gated forms do.


### Added

- Two new detection patterns: Linode API tokens
  (exactly 64 lowercase hex characters with no
  fixed prefix, so the pattern is semi-generic
  like the Hetzner and Datadog ones: it only fires
  behind a `linode` identifier and an assignment
  separator; Linode's API documentation shows the
  64-hex shape in its token examples) and ngrok
  authtokens (49 characters: a 27-character first
  segment starting with `2`, an underscore and a
  21-character second segment, as in published
  ngrok config examples). A bare 64-hex string is
  intentionally not matched. Fixtures plant
  dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each
  pattern is broken, and short bodies, a bare hex
  string and a wrong leading digit do not fire
  while the canonical forms do.

### Added

- Two new detection patterns: RapidAPI access
  tokens (exactly 50 characters of [a-z0-9_-] with
  no fixed prefix, so the pattern is semi-generic
  like the Hetzner and Datadog ones: it only fires
  behind a `rapidapi` identifier and an assignment
  separator; the gitleaks rapidapi-access-token
  rule fixes the 50-character shape) and Sendbird
  API tokens (exactly 40 lowercase hex characters,
  likewise semi-generic behind a `sendbird`
  identifier). Bare 50-character strings and bare
  hex strings are intentionally not matched.
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and short bodies, a
  bare token and a bare hex string do not fire
  while the canonical forms do.

### Added

- Two new detection patterns: Hetzner Cloud API
  tokens (exactly 64 alphanumeric characters with
  no fixed prefix, so the pattern is semi-generic
  like the Okta and Scaleway ones: it only fires
  behind a `hetzner` / `hcloud` identifier and an
  assignment separator; Hetzner's documentation
  fixes the 64-character length) and Datadog API
  keys (exactly 32 lowercase hex characters, or 40
  for application keys, likewise semi-generic
  behind a `datadog` / `dd_api` / `dd_app`
  identifier). Bare 64-character strings and bare
  hex strings are intentionally not matched.
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and short bodies, a
  bare token and a bare hex string do not fire
  while the canonical forms do.

### Added

- Two new detection patterns: Cloudflare API
  credentials in the current scannable format
  (`cfk_` global keys, `cfut_` user tokens, `cfat_`
  account tokens and `cfoat_` Wrangler OAuth tokens,
  each plus 40 or more characters; Cloudflare's
  token-formats documentation fixes the prefixes,
  and the pre-2026 unprefixed forms are
  intentionally not matched) and Upstash QStash
  signing keys (`sig_` plus a long alphanumeric
  body; Upstash SDK examples show the `sig_` form
  for both current and next signing keys). Neither
  format was named before, so both surfaced only
  behind a named assignment. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and short bodies, a `cfx_` prefix and a
  `sig-` prefix do not fire while the canonical
  forms do.

### Added

- Two new detection patterns: Fastmail API tokens
  (`fmu1-` plus a long body of letters, digits,
  underscores and hyphens; Fastmail's JMAP / MCP
  integration docs fix the prefix) and Scaleway
  secret keys (a bare UUID with no fixed prefix, so
  the pattern is semi-generic like the Okta one: it
  only fires behind a `scaleway` / `scw` identifier
  and an assignment separator, and a bare UUID
  elsewhere is intentionally not matched). Neither
  format was named before, so both surfaced only
  behind a named assignment. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and short `fmu1-` bodies, an `fmu2-`
  prefix, bare UUIDs and a non-hex Scaleway body do
  not fire while the canonical forms do.

### Added

- Two new detection patterns: Weights & Biases API
  keys (`wandb_v1_` plus a long body of letters,
  digits, underscores and hyphens; W&B's API-key
  documentation fixes the prefix, and the older
  40-hex format is intentionally not matched) and
  Intercom access tokens (`dG9rO` plus 50 or more
  base64 characters; the prefix is the base64 head
  of the `tok:` marker). Neither format was named
  before, so both surfaced only behind a named
  assignment. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  bodies / a wrong prefix do not fire.

- Two new detection patterns: Harness API tokens
  (`pat.` for personal account tokens / `sat.` for
  service account tokens, plus dot-separated segments
  of exactly 22, 24 and 20 characters; the gitleaks
  harness-api-key rule fixes that shape) and GitLab
  feed tokens (`glft-` plus a long body; GitLab's
  token prefix list documents the prefix, and the
  existing GitLab patterns covered only glpat- /
  glrt- / gldt- / glsoat- / gloas- / glcbt-). Neither
  format was named before, so both surfaced only
  behind a named assignment. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is
  broken, and short segments / a wrong GitLab prefix
  do not fire.

- Two new detection patterns: PubNub secret keys
  (`sec-c-` plus a UUID or the long encoded form
  shown in PubNub's examples; the secret key is
  server-only, while the client-safe `pub-c-` /
  `sub-c-` keys are intentionally not matched) and
  DeepL API Free authentication keys (a UUID body
  plus the `:fx` suffix DeepL's authentication docs
  use to identify free keys; the bare-UUID Pro form
  is intentionally not matched). Neither format was
  named before, so both surfaced only behind a named
  assignment. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  bodies / the client-safe PubNub forms / a bare UUID
  do not fire.

- Two new detection patterns: Nylas API keys
  (`nyk_v0_` for existing keys / `nyk_v1_` for the
  newer IAM keys, each plus a long body; Nylas's IAM
  announcement documents both prefixes) and Riot
  Games API keys (`RGAPI-` plus a UUID body in the
  documented 8-4-4-4-12 hex shape; a bare UUID is
  intentionally not matched). Neither format was
  named before, so both surfaced only behind a named
  assignment. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  bodies / wrong prefixes / a bare UUID do not fire.

- Two new detection patterns: GitLab OAuth
  application secrets (`gloas-` plus a long word /
  hyphen body) and GitLab CI/CD job tokens (`glcbt-`
  plus a long word / hyphen body), both from GitLab's
  documented token prefix list. The existing GitLab
  coverage stopped at `glpat-` / `glrt-` / `gldt-` /
  `glsoat-`, so both formats surfaced only behind a
  named assignment. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  bodies / wrong prefixes do not fire.

- Three new detection patterns: Google OAuth client
  secrets (`GOCSPX-` plus exactly 28 letters, digits,
  underscores or hyphens; the shape secret scanners
  key on) and Slack configuration tokens -- the access
  form (`xoxe.xoxp-` / `xoxe.xoxb-`, a digit and a long
  alphanumeric body) and the refresh form (`xoxe-`,
  a digit and a long alphanumeric body, about 146
  characters). No pattern named either format: the
  Google coverage stopped at API keys (`AIza...`) and
  access tokens (`ya29....`), and the Slack `xox[baprs]`
  pattern cannot match the `xoxe` prefix, so both
  surfaced only behind a Bearer <redacted> or a named
  assignment. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  bodies / wrong prefixes do not fire.

- Two new detection patterns: Adobe OAuth client
  secrets (`p8e-` plus exactly 32 alphanumeric
  characters; the gitleaks adobe-client-secret rule)
  and Microsoft Teams incoming webhook URLs
  (`https://<tenant>.webhook.office.com/webhookb2/`
  plus a group GUID, a tenant GUID, the literal
  `IncomingWebhook` segment, a 32-hex alternate id
  and a group-owner GUID; the URL alone grants
  posting). No pattern named either format, so a
  credential pasted into a session record surfaced
  only behind a Bearer <redacted> or a named assignment.
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail
  when each pattern is broken, and short bodies /
  a wrong host do not fire.


- Two new detection patterns: Fireworks AI API
  keys (`fw_` plus a long alphanumeric body; Warp's
  secret-redaction list fixes the shape at `fw_` plus
  24 alphanumeric characters and Fireworks' own docs
  use the same prefix) and Hugging Face organization
  access tokens (`api_org_` plus a long alphanumeric
  body; the gitleaks huggingface-organization-api-token
  shape -- only the user-token `hf_` form was covered).
  No pattern named either format, so a credential
  pasted into a session record surfaced only behind a
  Bearer <redacted> or a named assignment. Fixtures plant
  dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each pattern
  is broken, and short bodies do not fire.

- Two new detection patterns: Google OAuth access
  tokens (`ya29.` plus a long base64url body; the
  gitleaks google-oauth-access-token shape) and Okta
  API tokens (`00` plus exactly 40 word / hyphen
  characters, 42 in total; the gitleaks
  okta-access-token rule is semi-generic, so this
  pattern likewise only fires behind an `okta`
  identifier and an assignment separator, with the
  secret as the captured group -- a bare 42-character
  string is intentionally not matched). No pattern
  named either format, so a credential pasted into a
  session record surfaced only behind a Bearer prefix
  or a named assignment. Fixtures plant dummies in a
  Codex rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and
  short bodies, a wrong prefix and a context-free Okta
  shape do not fire.

- Two new detection patterns: Braintree access
  tokens (`access_token$production$` plus exactly 16
  lowercase alphanumeric characters, a `$` and
  exactly 32 lowercase hex characters; the gitleaks
  braintree-access-token rule fixes that shape) and
  Facebook access tokens (the fixed marker
  `EAACEdEose0cBA` plus a long alphanumeric body;
  the gitleaks facebook-access-token rule fixes that
  shape). No pattern named either format, so a
  credential pasted into a session record surfaced
  only behind a named assignment. Fixtures plant
  dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each pattern
  is broken, and short or mislabelled look-alikes do
  not fire.

- Two new detection patterns: ClickUp personal API
  tokens (`pk_` plus an 8-digit user id, an underscore
  and a long uppercase alphanumeric body; documented
  examples and secret format references fix that
  shape) and Ghost Admin API keys (exactly 24
  lowercase hex characters, a colon and exactly 64
  lowercase hex characters; Ghost's integration docs
  fix the `id:secret` format, and the bare-hex Content
  API key is intentionally not matched). No pattern
  named either format, so a credential pasted into a
  session record surfaced only behind a named
  assignment. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: NuGet API keys
  (`oy2` plus exactly 43 lowercase alphanumeric
  characters; documented secret examples fix that
  shape) and Checkout.com sandbox secret keys
  (`sk_sbox_` plus a long body; Checkout's API
  reference fixes the sandbox secret format, and the
  public `pk_sbox_` form is intentionally not
  matched). No pattern named either format, so a
  credential pasted into a session record surfaced
  only behind a named assignment. Fixtures plant
  dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each pattern
  is broken, and short look-alikes do not fire.

- Two new detection patterns: Trigger.dev secret keys
  (`tr_dev_` / `tr_prod_` plus a long body; Trigger.dev's
  authentication documentation fixes those prefixes)
  and Dub API keys (`dub_` plus a long body; Dub's
  API-key documentation fixes that prefix). No pattern
  named either format, so a credential pasted into a
  session record surfaced only behind a named
  assignment. Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new pairs fail
  when each pattern is broken, and short look-alikes do
  not fire.

- Two new detection patterns: Defined Networking API
  tokens (`dnkey-` plus a 26-character segment and a
  52-character segment; the gitleaks
  defined-networking-api-token rule fixes that shape)
  and Adafruit IO keys (`aio_` plus exactly 28
  alphanumeric characters; the documented example
  shape). No pattern named either format, so a
  credential pasted into a session record surfaced
  only behind a `Bearer` prefix or a named assignment.
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail when
  each pattern is broken, and short look-alikes do not
  fire.

- Two new detection patterns: Unkey root keys
  (`unkey_` plus a long base58 body; Unkey's root-key
  documentation fixes that prefix for management keys)
  and Polar access tokens (`polar_oat_` organization /
  `polar_at_u_` OAuth / `polar_cst_` customer-session
  prefixes plus a long body; Polar's authentication
  documentation fixes those prefixes). No pattern named
  either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a
  named assignment. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: Infracost API tokens
  (`ico-` plus exactly 32 alphanumeric characters; the
  gitleaks infracost-api-token rule fixes that shape) and
  HashiCorp Terraform Cloud / Enterprise API tokens (14
  alphanumeric characters, the literal `.atlasv1.` label
  and a 60-70 character body; the gitleaks
  hashicorp-tf-api-token rule fixes that shape, and the
  existing HashiCorp pattern covered only Vault `hvs.`
  tokens, a different product). No pattern named either
  format, so a credential pasted into a session record
  surfaced only behind a `Bearer` prefix or a named
  assignment. Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new pairs fail when
  each pattern is broken, and short look-alikes do not
  fire.

- Two new detection patterns: PlanetScale database
  passwords (`pscale_pw_` plus exactly 43 word / hyphen
  characters; the gitleaks planetscale-password rule
  fixes that shape, and the existing PlanetScale pattern
  covered only the `pscale_tkn_` API-token form) and
  Supabase secret API keys (`sb_secret_` plus a long
  body; Supabase's API-key documentation fixes that
  prefix for the post-2025 key system, and the existing
  Supabase pattern covered only the `sbp_` personal
  access token). No pattern named either format, so a
  credential pasted into a session record surfaced only
  behind a `Bearer` prefix or a named assignment.
  Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail when
  each pattern is broken, and short look-alikes do not
  fire. (Two first-choice candidates, Shopify `shpss_`
  and Square `sq0csp-`, were dropped after a coverage
  scan showed the existing Shopify / Square patterns
  already match them.)

- Two new detection patterns: Grafana Cloud API
  tokens (`glc_` plus a long base64 body; Grafana
  Cloud docs and the gitleaks grafana-cloud-api-token
  rule fix that prefix, distinct from the on-prem
  `glsa_` service-account form) and GitLab scoped
  access tokens (`glsoat-` plus a long body; GitLab's
  documented token prefix list and the gitleaks
  gitlab-scoped-access-token rule fix that shape, and
  the existing patterns covered only `glpat-` /
  `glrt-` / `gldt-`). No pattern named either format,
  so a credential pasted into a session record
  surfaced only behind a `Bearer` prefix or a named
  assignment. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  look-alikes do not fire.


- Two new detection patterns: LaunchDarkly access
  tokens (`api_key-` / `sdk-` / `mob-` plus exactly 40
  lowercase hex characters; the gitleaks
  launchdarkly-access-token rule fixes that shape) and
  Samsara API tokens (`samsara_api_` plus a long
  alphanumeric body; the Samsara API docs show bearer
  tokens in that prefixed form). No pattern named
  either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a
  named assignment, even though feature-flag and fleet
  wiring run inside agent sessions. Fixtures plant
  dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each pattern
  is broken, and short look-alikes do not fire.

- Two new detection patterns: GoCardless access
  tokens (`live_` / `sandbox_` plus exactly 40
  characters of [A-Za-z0-9-_=]; the gitleaks
  gocardless-api-token rule fixes the live_ body at
  40 such characters) and JFrog Artifactory API keys
  (`AKCp` plus exactly 69 alphanumeric characters;
  the gitleaks artifactory-api-key rule fixes that
  shape). No pattern named either format, so a
  credential pasted into a session record surfaced
  only behind a `Bearer` prefix or a named
  assignment, even though billing and artifact
  publishing run inside agent sessions. Fixtures
  plant dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when each
  pattern is broken, and short look-alikes do not
  fire.

- Two new detection patterns: WooCommerce consumer
  keys (`ck_` plus exactly 40 lowercase hex characters)
  and WooCommerce consumer secrets (`cs_` plus exactly
  40 lowercase hex characters; WooCommerce generates
  the pair with those prefixes and 40-hex bodies, and
  the secret is shown only once). No pattern named
  either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a
  named assignment, even though store wiring runs
  inside agent sessions. Fixtures plant dummies in a
  Codex rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: Stytch project secrets
  (`secret-test-` / `secret-live-` plus a long base64
  body; the format is stated in the Stytch SDK docs,
  whose examples show a URL-safe body with `=` padding)
  and Liveblocks secret keys (`sk_dev_` / `sk_prod_`
  plus a long body; Liveblocks docs show the secret key
  as server-side only, and the public `pk_...` form is
  intentionally not matched). No pattern named either
  format, so a credential pasted into a session record
  surfaced only behind a `Bearer` prefix or a named
  assignment, even though auth and realtime wiring runs
  inside agent sessions. Fixtures plant dummies in a
  Codex rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: Razorpay Key IDs
  (`rzp_test_` / `rzp_live_` plus exactly 14 alphanumeric
  characters; the prefixes are stated in Razorpay's
  integration docs and the body length follows the
  gitleaks razorpay rule) and Paddle Billing API keys
  (`pdl_live_apikey_` / `pdl_sdbx_apikey_` plus a
  26-character ID segment, a 22-character secret segment
  and a 3-character version/checksum segment -- 69
  characters in total, per the exact regex in Paddle's
  official authentication docs). No pattern named either
  format, so a credential pasted into a session record
  surfaced only behind a `Bearer` prefix or a named
  assignment, even though payment and billing wiring
  runs inside agent sessions. Fixtures plant dummies in
  a Codex rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: Clojars deploy tokens
  (`CLOJARS_` plus exactly 60 alphanumeric characters,
  case-insensitive, per the gitleaks clojars-api-token
  rule) and Scalingo API tokens (`tk-us-` plus exactly
  48 word or hyphen characters, per the gitleaks
  scalingo-api-token rule). No pattern named either
  format, so a token pasted into a session record surfaced
  only behind a `Bearer` prefix or a named assignment,
  even though Clojure library publishing and PaaS
  deployment run inside agent sessions. Fixtures plant
  dummies in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is broken,
  and short look-alikes do not fire.

- Two new detection patterns: Octopus Deploy API keys
  (`API-` plus exactly 26 uppercase alphanumeric
  characters, per the gitleaks octopus-deploy-api-key
  rule) and RubyGems API tokens (`rubygems_` plus
  exactly 48 lowercase hex characters, per the gitleaks
  rubygems-api-token rule). No pattern named either
  format, so a key pasted into a session record surfaced
  only behind a `Bearer` prefix or a named assignment,
  even though deployment automation and gem publishing
  run inside agent sessions. Fixtures plant dummies in a
  Codex rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and short
  look-alikes do not fire.


- Two new detection patterns: Mapbox secret tokens
  (`sk.` plus a JWT-shaped body whose first segment starts
  with `eyJ`; token strings begin with `pk.ey` or `sk.ey`,
  and only the secret `sk.` form is matched -- the public
  `pk.` form is an identifier meant for client code) and
  MailerSend API tokens (`mlsn.` prefix plus a long body;
  MailerSend docs and integration guides state the token
  starts with `mlsn.`). No pattern named either format, so
  a token pasted into a session record surfaced only behind
  a `Bearer` prefix or a named assignment. Fixtures plant
  dummies in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is broken, and
  short look-alikes (including `pk.eyJ...`) do not fire.

- Two new detection patterns: Cerebras API keys
  (`csk-` plus exactly 48 lowercase alphanumeric characters;
  Cerebras integration docs state the key starts with
  `csk-`) and Voyage AI API keys (`pa-` dashboard keys for
  api.voyageai.com / `al-` MongoDB Atlas Model API keys for
  ai.mongodb.com, each plus a long body, per the prefix
  routing of the official voyageai SDK). No pattern named
  either format, so a key pasted into a session record
  surfaced only behind a `Bearer` prefix or a named
  assignment, even though inference and embedding wiring
  run inside agent sessions. Fixtures plant dummies in a
  Codex rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: ReadMe API keys
  (`rdme_` plus a long word-character body, per ReadMe's
  API reference giving the token shape as `rdme_\w+`) and
  Frame.io developer tokens (`fio-u-` plus exactly 64
  characters, per the gitleaks frameio-api-token rule).
  No pattern named either format, so a token pasted into
  a session record surfaced only behind a `Bearer` prefix
  or a named assignment, even though docs sync and video
  review wiring run inside agent sessions. Fixtures plant
  dummies in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is broken, and
  short look-alikes do not fire.

- Two new detection patterns: Heroku API keys v2
  (`HRKU-AA` plus exactly 58 URL-safe characters, per the
  gitleaks heroku-api-key-v2 rule; the legacy v1 form is a
  bare UUID and is intentionally not matched by shape) and
  Xata API keys (`xau_` plus a long body, per Xata's
  integration docs stating keys start with `xau_`). No
  pattern named either format, so a key pasted into a
  session record surfaced only behind a `Bearer` prefix or
  a named assignment, even though deploy and database
  wiring routinely run inside agent sessions. Fixtures
  plant dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each pattern is
  broken, and short look-alikes do not fire.

- Two new detection patterns: Alibaba Cloud AccessKey IDs
  (`LTAI` plus exactly 20 alphanumeric characters, per the
  gitleaks alibaba-access-key-id rule) and Tencent Cloud
  SecretIds (`AKID` plus 32 alphanumeric characters, 36 in
  total, per Tencent CAM documentation). No pattern named
  either format, so a credential identifier pasted into a
  session record surfaced only behind a `Bearer` prefix or
  a named assignment, even though cloud wiring routinely
  runs inside agent sessions. Fixtures plant dummies in a
  Codex rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  look-alikes do not fire.


- Two new detection patterns: Bitbucket tokens
  (`ATBB` app passwords / `ATCT` repository, workspace and
  project access tokens, plus a long body; the prefixes were
  confirmed by Atlassian staff, and Atlassian API tokens
  (`ATATT…`) were already covered) and Duffel API tokens
  (`duffel_test_` for test mode / `duffel_live_` for live
  mode, plus a 43-character URL-safe body, per Duffel's
  getting-started docs). No pattern named either format,
  so a credential pasted into a session record surfaced
  only behind a `Bearer` prefix or a named assignment,
  even though repo and flight-booking wiring routinely
  run inside agent sessions. Fixtures plant dummies in a
  Codex rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: EasyPost API tokens
  (`EZAK` for production / `EZTK` for test, plus exactly 54
  alphanumeric characters, per the gitleaks easypost rules)
  and Asana personal access tokens (new format: `1/` plus a
  numeric segment, a colon, and a 32-character body, per
  Asana's documented PAT shape; the older `0/` shape is
  intentionally not matched). No pattern named either
  format, so a credential pasted into a session record
  surfaced only behind a `Bearer` prefix or a named
  assignment, even though shipping and task wiring routinely
  run inside agent sessions. Fixtures plant dummies in a
  Codex rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: GitBook API tokens
  (`gb_api_` plus a long alphanumeric body; GitBook's
  developer settings issue personal access tokens starting
  with `gb_api_`, shown once at creation) and Inngest
  signing keys (`signkey-<env>-` for prod / test / branch /
  staging plus a long lowercase hex body; Inngest's API
  docs state the signing key begins with `signkey-`, and
  the SDKs hex-decode the remainder after the prefix. The
  prefix-less event keys are intentionally not matched).
  No pattern named either format, so a credential pasted
  into a session record surfaced only behind a `Bearer`
  prefix or a named assignment, even though docs and
  workflow wiring routinely run inside agent sessions.
  Fixtures plant dummies in a Codex rollout; the mutation
  check confirms only the new pairs fail when each pattern
  is broken, and short look-alikes do not fire.

- Two new detection patterns: Flutterwave secret keys
  (`FLWSECK-` for live / `FLWSECK_TEST-` for test, plus a
  32-character hex body and a trailing `-X`, per the gitleaks
  flutterwave-secret-key rule and Flutterwave's dashboard key
  display; the public `FLWPUBK` keys are safe to expose and are
  intentionally not matched) and ElevenLabs API keys (`sk_`
  plus exactly 48 lowercase hex characters, shown once at
  creation; the underscore form is distinct from the `sk-`
  dash family and from Stripe's `sk_live_` / `sk_test_` bodies,
  which start with a non-hex word). No pattern named either
  format, so a credential pasted into a session record surfaced
  only behind a `Bearer` prefix or a named assignment, even
  though payment and voice wiring routinely run inside agent
  sessions. Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail when each
  pattern is broken, and short look-alikes do not fire.

- Two new detection patterns: Statsig server secret keys
  (`secret-` plus a long alphanumeric body, per Statsig's
  docs, which use the `secret-` prefix for server keys; the
  public `client-` keys are identifiers and are
  intentionally not matched) and GitLab deploy tokens
  (`gldt-` plus exactly 20 characters of `[A-Za-z0-9_-]`,
  per GitLab's token overview; the existing GitLab patterns
  covered only `glpat-` and `glrt-`). No pattern named
  either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a named
  assignment, even though feature-flag and git-clone wiring
  routinely run inside agent sessions. Fixtures plant
  dummies in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is broken, and
  short look-alikes do not fire.

- Two new detection patterns: Dropbox short-lived access
  tokens (`sl.` plus exactly 135 characters of
  `[a-z0-9\-=_]`, per the gitleaks
  dropbox-short-lived-api-token rule) and Typeform personal
  access tokens (`tfp_` plus a long body; Typeform's own
  docs show a 40-character hex example and the gitleaks
  typeform-api-token rule allows 59 characters). No pattern
  named either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a named
  assignment, even though file-sync and form wiring
  routinely run inside agent sessions. Fixtures plant
  dummies in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is broken, and
  short look-alikes do not fire.

- Two new detection patterns: Dynatrace API tokens
  (`dt0c01.` plus a 24-character uppercase public portion
  and a 64-character uppercase secret portion, per the
  regex Dynatrace itself publishes for the format) and
  Shippo API tokens (`shippo_live_` / `shippo_test_` plus
  a 40-character lowercase hex body, per Shippo's auth
  docs). No pattern named either format, so a credential
  pasted into a session record surfaced only behind a
  `Bearer` prefix or a named assignment, even though
  observability and shipping wiring routinely run inside
  agent sessions. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new pairs
  fail when each pattern is broken, and short look-alikes
  do not fire.

- Two new detection patterns: age secret keys
  (`AGE-SECRET-KEY-1` plus exactly 58 characters of the
  uppercase Bech32 character set, per the age format
  specification's secret-key encoding) and Discord bot
  tokens (three dot-separated segments of 24 / 6 / 27+
  characters, the shape the gitleaks discord rule matches;
  the webhook URL form was already covered, the standalone
  bot token was not). No pattern named either format, so a
  credential pasted into a session record surfaced only
  behind a `Bearer` prefix or a named assignment, even though
  file-encryption and bot wiring routinely run inside agent
  sessions. Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail when each
  pattern is broken, and short look-alikes do not fire.


- Two new detection patterns: Mailgun private API keys
  (`key-` plus exactly 32 lowercase hex characters, per the
  gitleaks Mailgun rule; the newer unprefixed segmented form
  is deliberately not matched on shape alone) and Fauna
  secrets (`fnA` plus a long body; Fauna docs show secrets
  beginning `fn...` and shown only once). No pattern named
  either format, so a credential pasted into a session record
  surfaced only behind a `Bearer` prefix or a named
  assignment, even though email and database wiring routinely
  run inside agent sessions. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new pairs
  fail when each pattern is broken, and short look-alikes
  do not fire.

- Two new detection patterns: Neon API keys (`napi_` plus
  exactly 64 alphanumeric characters, per Neon's API key
  docs) and Browserbase API keys (`bb_live_` plus a long
  body). No pattern named either format, so a credential
  pasted into a session record surfaced only behind a
  `Bearer` prefix or a named assignment, even though
  database and browser-automation wiring routinely run
  inside agent sessions. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new pairs
  fail when each pattern is broken, and short look-alikes
  do not fire.

- Two new detection patterns: Axiom tokens (`xaat-` API tokens /
  `xapt-` personal access tokens, per Axiom's CLI and API docs)
  and Langfuse secret keys (`sk-lf-` plus a long body, per
  Langfuse's docs; the paired `pk-lf-` public key is an
  identifier, not a secret, and deliberately does not fire).
  No pattern named either format, so a credential pasted into
  a session record surfaced only behind a `Bearer` prefix or
  a named assignment, even though telemetry and LLM-tracing
  wiring routinely run inside agent sessions. Fixtures plant
  dummies in a Codex rollout; the mutation check confirms only
  the new pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: CircleCI personal API tokens
  (`CCIPAT_` plus a 22-character alphanumeric segment, an
  underscore, and a 40-character hex segment; the shape shown
  in CircleCI support examples and matched by the gitleaks
  rule) and Infisical service tokens (of the form
  `st.<id>.<secret>`, per Infisical's service token docs).
  No pattern named either format, so a credential pasted into
  a session record surfaced only behind a `Bearer` prefix or
  a named assignment, even though CI and secrets wiring
  routinely run inside agent sessions. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: Fly.io access tokens
  (printed as `FlyV1 fm2_...`; the macaroon library also names
  `fm1r` / `fm1a` / `fo1` labels) and Honeycomb ingest API keys
  (`hcaik_` plus a long body; the `hc<letter>i<letter>_` family
  named in libhoney's classic ingest-key regex). No pattern
  named either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a named
  assignment, even though deploy and telemetry wiring routinely
  run inside agent sessions. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new pairs fail
  when each pattern is broken, and short look-alikes do not fire.

- Two new detection patterns: Apify API tokens
  (`apify_api_` plus a long alphanumeric body; Apify uses
  personal API tokens prefixed `apify_api_` for all
  authentication) and Jina AI API keys (`jina_` plus a long
  base62 body, typically 40-60 characters total; Jina's own
  error guidance describes a valid key as starting with
  `jina_`). No pattern named either format, so a credential
  pasted into a session record surfaced only behind a
  `Bearer` prefix or a named assignment, even though scraping
  and reader/search wiring routinely run inside agent
  sessions. Fixtures plant dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail when each
  pattern is broken, and short look-alikes do not fire.

- Two new detection patterns: Prefect API keys
  (`pnu_` user / `pnb_` service-account, each plus a
  36-character alphanumeric body; Prefect's CLI validates
  those prefixes and the gitleaks rule fixes the body length)
  and Pulumi access tokens (`pul-` plus exactly 40 lowercase
  hex characters; the format matched by GitHub secret scanning
  and gitleaks). No pattern named either format, so a
  credential pasted into a session record surfaced only behind
  a `Bearer` prefix or a named assignment, even though
  orchestration and infrastructure deploys routinely run
  inside agent sessions. Fixtures plant dummies in a Codex
  rollout; the mutation check confirms only the new pairs fail
  when each pattern is broken, and short look-alikes do not
  fire.

- Two new detection patterns: Netlify personal access tokens
  (`nfp_` plus a long body; Netlify's token-format notice says
  personal access tokens carry the `nfp` prefix) and E2B API
  keys (`e2b_` plus a lowercase hex body; E2B's auth package
  names PrefixAPIKey = "e2b_" and the official SDKs validate
  that form locally). No pattern named either format, so a
  credential pasted into a session record surfaced only behind
  a `Bearer` prefix or a named assignment, even though deploy
  and sandbox wiring routinely run inside agent sessions.
  Fixtures plant dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each pattern is broken,
  and short look-alikes do not fire.

- Two new detection patterns: GitLab runner authentication
  tokens (`glrt-` plus a long body; GitLab's runner
  documentation says the tokens are recognizable by their
  `glrt-` prefix) and Deno Deploy access tokens (`ddp_`
  personal / `ddo_` organization, each plus a 36-character
  alphanumeric body). No pattern named either format -- the
  existing GitLab pattern covers only `glpat-` -- so a
  credential pasted into a session record surfaced only
  behind a `Bearer` prefix or a named assignment, even though
  runner registration and deploy wiring routinely run inside
  agent sessions. Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new pairs fail when
  each pattern is broken, and short look-alikes do not fire.

- Two new detection patterns: Docker Hub access tokens
  (`dckr_pat_` personal / `dckr_oat_` organization, each plus a
  long url-safe body; Docker's Hub API docs use the `dckr_pat_`
  form) and Slack app-level tokens (`xapp-` plus a long body,
  including the rotating `xoxe.xapp-` form named in Slack's
  token documentation; the existing Slack pattern covers only
  the `xox[baprs]` family). No pattern named either format, so
  a credential pasted into a session record surfaced only
  behind a `Bearer` prefix or a named assignment -- even though
  image publishing and Slack bot wiring routinely run inside
  agent sessions. Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new pairs fail when
  each pattern is broken, and short look-alikes do not fire.

- Two new detection patterns: 1Password service account tokens
  (`ops_` plus a long base64url body; the prefix is named in
  1Password's service-account documentation, and the length
  floor keeps short `ops_...` words from firing) and
  Contentful personal access tokens (`CFPAT-` plus a long
  body; Contentful's CMA token format). No pattern named
  either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a named
  assignment -- even though vault automation and CMS wiring
  routinely run inside agent sessions. Fixtures plant
  dummies in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is broken, and
  short look-alikes do not fire.

- Two new detection patterns: HubSpot private app tokens
  (`pat-na1-` / `pat-eu1-` plus a UUID body; the prefix names
  the portal region) and Sonar tokens (`squ_` user /
  `sqp_` project analysis / `sqa_` global analysis, each
  plus a 40-char hex body, the prefixes named in AWS
  Secrets Manager's SonarQube token docs). No pattern named
  either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a named
  assignment -- even though CRM and code-quality wiring
  routinely run inside agent sessions. Fixtures plant
  dummies in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is broken, and
  short look-alikes and a region-less `pat-` string do not
  fire.

- Two new detection patterns: Brevo API keys
  (`xkeysib-` plus a long body; the SMTP variant is
  `xsmtpsib-`) and Mailchimp API keys (exactly 32 lowercase
  hex characters plus a `-us<dc>` / `-eu<dc>` data-centre
  suffix, which is part of the key). No pattern named either
  format, so a credential pasted into a session record
  surfaced only behind a `Bearer` prefix or a named
  assignment -- even though mail wiring routinely runs inside
  agent sessions. Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new pairs fail when
  each pattern is broken, and short look-alikes and a bare
  32-char hex string do not fire.

- Two new detection patterns: Firecrawl API keys
  (`fc-` plus a long alphanumeric body; Firecrawl's own
  introduction docs show the `fc-` prefix) and Postman API
  keys (`PMAK-` plus two lowercase-hex segments). No pattern
  named either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a named
  assignment -- even though web-scraping and API-testing
  wiring routinely run inside agent sessions. Fixtures plant
  dummies in a Codex rollout; the mutation check confirms
  only the new pairs fail when each pattern is broken, and
  short look-alikes do not fire.

- Two new detection patterns: OpenRouter API keys
  (`sk-or-v1-` plus exactly 64 lowercase hex characters, the
  format in OpenRouter's authentication docs) and Tavily API
  keys (`tvly-`, or `tvly-dev-` for development keys, plus a
  long body). No pattern named either format, so a credential
  pasted into a session record surfaced only under a generic
  pattern, behind a `Bearer` prefix or behind a named
  assignment -- even though LLM-gateway and web-search wiring
  routinely run inside agent sessions. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms only the
  new pairs fail when each pattern is broken, and short
  look-alikes do not fire.

- Two new detection patterns: Buildkite API access tokens
  (`bkua_` plus a long body; Buildkite's token security docs
  list the prefix) and Sourcegraph access tokens (`sgp_`,
  an optional 16-hex instance identifier or `local`, then a
  40-hex body). No pattern named either format, so a
  credential pasted into a session record surfaced only
  behind a `Bearer` prefix or a named assignment -- even
  though CI and code-search tooling routinely run inside
  agent sessions. Fixtures plant dummies in a Codex rollout;
  the mutation check confirms only the new pairs fail when
  each pattern is broken, and short look-alikes do not fire.

- Two new detection patterns: Atlassian API tokens
  (`ATATT` plus a long body; scoped tokens are documented as
  starting with `ATATT` and the common classic form is
  `ATATT3xFfGF0...`) and Airtable personal access tokens
  (`pat` plus a 14-character identifier, a dot, and a long
  secret segment, in Airtable's token format). No pattern
  named either format, so a credential pasted into a session
  record surfaced only behind a `Bearer` prefix or a named
  assignment -- even though Jira / Bitbucket and base
  automation routinely run inside agent sessions. Fixtures
  plant dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when each pattern is
  broken, and short look-alikes do not fire.

- Two new detection patterns: Render API keys
  (`rnd_` plus a long alphanumeric body; Render's examples and
  client docs show the `rnd_xxxx...` form) and Cloudinary
  environment URLs
  (`cloudinary://<api_key>:<api_secret>@<cloud_name>`, the
  `CLOUDINARY_URL` form in Cloudinary's docs; the secret segment
  is required, so a bare cloud reference does not fire). No
  pattern named either format, so a credential pasted into a
  session record surfaced only behind a `Bearer` prefix or a
  named assignment -- even though deploy and media wiring
  routinely run inside agent sessions. Fixtures plant dummies
  in a Codex rollout; the mutation check confirms only the new
  pairs fail when each pattern is broken, and short look-alikes
  do not fire.

- One new detection pattern: Databricks personal access tokens
  (`dapi` plus exactly 32 lowercase hex characters, with an
  optional `-<digit>` suffix some workspaces append; the format
  is documented in Databricks token references and AWS Secrets
  Manager DatabricksPAT docs). No pattern named this format,
  so a token pasted into a session record surfaced only behind
  a `Bearer` prefix or a named assignment -- even though data /
  ML work routinely runs inside agent sessions. Fixtures plant
  a dummy in a Codex rollout; the mutation check confirms only
  the new pair fails when the pattern is broken, and short
  look-alikes do not fire.

- One new detection pattern: New Relic user API keys
  (`NRAK-` plus a 27-character alphanumeric body; New Relic's
  docs say most user keys begin with the prefix `NRAK-`, and
  the NerdGraph API expects exactly this key type). No pattern
  named this format, so a key pasted into a session record
  surfaced only behind a `Bearer` prefix or a named
  assignment -- even though observability wiring routinely
  runs inside agent sessions. Fixtures plant a dummy in a
  Codex rollout; the mutation check confirms only the new
  pair fails when the pattern is broken, and short
  look-alikes do not fire.

- One new detection pattern: PostHog private keys
  (`phx_` personal API keys and `phs_` project secret keys,
  each plus a long alphanumeric body; PostHog's docs name
  these two as the private key types). The project token
  (`phc_`) is public by design -- it ships in frontend
  snippets -- so it is deliberately not matched. No pattern
  named this format, so a personal key pasted into a session
  record surfaced only behind a `Bearer` prefix or a named
  assignment -- even though analytics wiring routinely runs
  inside agent sessions. Fixtures plant a dummy in a Codex
  rollout; the mutation check confirms only the new pair
  fails when the pattern is broken, and short look-alikes
  and `phc_` project tokens do not fire.

- One new detection pattern: Pinecone API keys
  (`pcsk_` plus a short block, an underscore and a long block
  for current keys; Pinecone's API documentation states new
  keys use the format `pckey_<public-label>_<unique-key>`).
  No pattern named this format, so one pasted into a session
  record surfaced only behind a `Bearer` prefix or a named
  assignment -- even though vector-database / RAG wiring
  routinely runs inside agent sessions. Fixtures plant a
  dummy in a Codex rollout; the mutation check confirms only
  the new pair fails when the pattern is broken, and short
  look-alikes do not fire.

- One new detection pattern: Figma personal access tokens
  (`figd_` plus a long alphanumeric / underscore body, per
  Figma's token guidance that a personal access token starts
  with `figd_` and is shown only once). No pattern named this
  format, so one pasted into a session record surfaced only
  behind a `Bearer` prefix or a named assignment -- even though
  design work runs inside agent sessions and the Figma MCP
  servers take exactly this token as their credential.
  Fixtures plant a dummy in a Codex rollout; the mutation
  check confirms only the new pair fails when the pattern is
  broken, and short look-alikes do not fire.

- One new detection pattern: LangSmith API keys
  (`lsv2_pt_` personal access tokens, `lsv2_sk_` service keys
  and `lsv2_tr_` tracing keys, per LangChain's documentation
  that a LangSmith API key starts with `lsv2_`, followed by a
  long body; the PAT form is a hex block, an underscore and a
  shorter hex block). No pattern named this format, so one
  pasted into a session record surfaced only behind a
  `Bearer` prefix or a named assignment -- even though
  tracing / evaluation wiring routinely runs inside agent
  sessions. Fixtures plant a dummy in a Codex rollout;
  the mutation check confirms only the new pair fails when
  the pattern is broken, and short look-alikes do not fire.

- One new detection pattern: Supabase personal access tokens
  (`sbp_` plus a long body; the classic form validated by the
  Supabase CLI is `sbp_` plus 40 hex chars, with optional
  `oauth_` / `v0_` infixes). No pattern named this format, so
  one pasted into a session record surfaced only behind a
  `Bearer` prefix or a named assignment -- even though
  Supabase Management API / MCP wiring routinely runs inside
  agent sessions. Fixtures plant a dummy in a Codex rollout;
  the mutation check confirms only the new pair fails when
  the pattern is removed, and short look-alikes do not fire.

- One new detection pattern: Tailscale tokens
  (`tskey-api-` for API access tokens, `tskey-auth-` for auth
  keys and `tskey-client-` for OAuth client secrets, each
  identifiable by its prefix per Tailscale's API documentation,
  followed by a long body). No pattern named this format, so one
  pasted into a session record surfaced only behind a
  `Bearer` prefix or a named assignment -- even though tailnet
  wiring routinely runs inside agent sessions. Fixtures plant a
  dummy in a Codex rollout; the mutation check confirms only
  the new pair fails when the pattern is removed, and short
  look-alikes do not fire.

- Two new detection patterns: PlanetScale tokens
  (`pscale_tkn_` for service tokens and `pscale_oauth_` for
  OAuth tokens, followed by a long body, per PlanetScale's
  published service-token documentation) and Square tokens
  (`sq0atp-` personal / production access tokens and
  `sq0csp-` OAuth application secrets, followed by a 22+ char
  body). Neither format was named by any pattern, so one
  pasted into a session record surfaced only behind a
  `Bearer` prefix or a named assignment -- even though
  database and payment work routinely runs inside agent
  sessions. Fixtures plant both dummies in a Codex rollout;
  the mutation check confirms only the new pairs fail when
  the patterns are removed, and short look-alikes do not
  fire.

- Two new detection patterns: Sentry auth tokens
  (`sntryu_` plus 64 hex chars for personal tokens, `sntrys_`
  plus a payload segment and a 43-char segment for organization
  tokens, per Sentry's published token formats) and Doppler
  tokens (`dp.ct.` / `dp.pt.` / `dp.sa.` / `dp.scim.` /
  `dp.audit.`, plus `dp.st.` service tokens with an optional
  config slug, followed by a 40-44 char body, per Doppler's
  published token formats). Neither format was named by any
  pattern, so one pasted into a session record surfaced only
  behind a `Bearer` prefix or a named assignment -- even though
  release and secrets-injection work routinely runs inside
  agent sessions. Fixtures plant both dummies in a Codex
  rollout; the mutation check confirms only the new pairs fail
  when the patterns are removed, and short look-alikes do not
  fire.

- Two new detection patterns: Grafana service account tokens
  (`glsa_` plus a long alphanumeric body) and HashiCorp Vault
  tokens (`hvs.` service / `hvb.` batch prefix plus a long body).
  Neither format was named by any pattern, so one pasted into a
  session record surfaced only behind a `Bearer` prefix or a named
  assignment -- even though dashboard and secrets wiring routinely
  runs inside agent sessions. Fixtures plant both dummies in a Codex
  rollout; the mutation check confirms only the new pairs fail when
  the patterns are removed.

- Two new detection patterns: Shopify access tokens
  (`shpat_` / `shpca_` / `shppa_` / `shpss_` plus 32 hex chars) and
  DigitalOcean personal access tokens (`dop_v1_` plus 64 hex chars).
  Neither format was named by any pattern, so one pasted into a
  session record surfaced only behind a `Bearer` prefix or a named
  assignment -- even though store and infrastructure flows routinely
  run inside agent sessions. Fixtures plant both dummies in a Codex
  rollout; the mutation check confirms only the new pairs fail when
  the patterns are removed, and short look-alikes do not fire.

- One new detection pattern: database / broker connection URLs
  with an embedded password
  (`postgres://user:<password>@host`, also `mysql://`,
  `mongodb://` / `mongodb+srv://`, `redis://` / `rediss://` and
  `amqp://` / `amqps://`). The URL alone is the credential, so one
  pasted into a session record (a `DATABASE_URL` / `REDIS_URL`
  wiring step) surfaced only if a named assignment happened to wrap
  it. The password segment is required, so bare
  `scheme://host` / `scheme://user@host` strings do not fire.
  Fixtures plant a dummy in a Codex rollout; the mutation check
  confirms only the new pair fails when the pattern is removed.

- Two new detection patterns: Slack incoming-webhook URLs
  (`https://hooks.slack.com/services/<team>/<channel>/<token>`, where
  the URL itself is the credential) and Telegram bot tokens
  (`<bot id>:<35-char secret>`). Neither format was named by any
  pattern, so one pasted into a session record surfaced only behind a
  named assignment -- even though notification and bot flows
  routinely run inside agent sessions. Fixtures plant both dummies in
  a Codex rollout; the mutation check confirms only the new pairs
  fail when the patterns are removed.

- Two new detection patterns: Twilio API keys (`SK` plus 32 hex
  chars) and Discord webhook URLs
  (`https://discord.com/api/webhooks/<id>/<token>`). Neither format
  was named by any pattern, so one pasted into a session record
  surfaced only behind a `Bearer` prefix or a named assignment (the
  webhook URL needs neither -- the URL itself is the credential) --
  even though SMS and notification flows routinely run inside agent
  sessions. Fixtures plant both dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail when the patterns
  are removed.

- Two new detection patterns: Linear API keys (`lin_api_...`) and
  Notion integration tokens (`ntn_<digits>_...`). Neither format was
  named by any pattern, so one pasted into a session record surfaced
  only behind a `Bearer` prefix or a named assignment -- even though
  issue-tracking and docs flows routinely run inside agent sessions.
  Fixtures plant both dummies in a Codex rollout; the mutation check
  confirms only the new pairs fail when the patterns are removed.

- Two new detection patterns: Replicate API tokens (`r8_...`) and
  Resend API keys (`re_...`). Neither format was named by any
  pattern, so one pasted into a session record surfaced only behind
  a `Bearer` prefix or a named assignment -- even though model
  inference and mail-sending flows routinely run inside agent
  sessions. Fixtures plant both dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail when the
  patterns are removed.

- Two new detection patterns: Groq API keys (`gsk_...`) and
  Perplexity API keys (`pplx-...`). Neither format was named by any
  pattern, so one pasted into a session record surfaced only behind
  a `Bearer` prefix or a named assignment -- even though inference
  and search flows routinely run inside agent sessions. Fixtures
  plant both dummies in a Codex rollout; the mutation check confirms
  only the new pairs fail when the patterns are removed.

- Two new detection patterns: SendGrid API keys
  (`SG.<22 chars>.<43 chars>`) and PyPI API tokens (`pypi-…`).
  Neither format was named by any pattern, so one pasted into a
  session record surfaced only behind a `Bearer` prefix or a named
  assignment -- even though mail-sending and package-publishing
  flows routinely run inside agent sessions. Fixtures plant both
  dummies in a Codex rollout; the mutation check confirms only the
  new pairs fail when the patterns are removed.

- Two new detection patterns: Stripe secret/restricted keys
  (`sk_live_…` / `sk_test_…` / `rk_live_…` / `rk_test_…`) and Stripe
  webhook signing secrets (`whsec_…`). The OpenAI pattern requires
  `sk-` with a hyphen, so the underscore Stripe form was only caught
  behind a `Bearer` prefix or a named assignment, even though payment
  work (checkout, webhooks, refunds) routinely runs inside agent
  sessions. Fixtures plant both dummies in a Codex rollout; the
  mutation check confirms only the new pairs fail when the patterns
  are removed.

- Two new detection patterns: xAI API keys (`xai-…`) and npm access
  tokens (`npm_…`, exactly 36 alphanumeric characters after the
  prefix). Neither format was named by any pattern, so one pasted
  into a session record surfaced only behind a `Bearer` prefix or a
  named assignment -- even though Grok Build, whose ecosystem the
  xAI key belongs to, is one of the scanned targets, and npm
  publishing flows routinely run inside agent sessions. Fixtures
  plant a dummy xAI key in a Grok session record and a dummy npm
  token in a Codex rollout; the mutation check confirms only the
  new pairs fail when the patterns are removed.

- New detection pattern `github_token_other`: GitHub's remaining
  documented token prefixes (`gho_…` OAuth access tokens, `ghu_…`
  user-to-server, `ghs_…` server-to-server, `ghr_…` refresh tokens).
  Only `ghp_…` and
  `github_pat_…` were covered, so an OAuth or GitHub App token in a
  session record surfaced only behind a `Bearer` prefix or a named
  assignment. A fixture plants a dummy `gho_` token in a Codex
  rollout record; the mutation check confirms only the new pair
  fails when the pattern is removed.

- Claude Code MCP logs: the `claude` target now also scans
  `~/.cache/claude-cli-nodejs`, where Claude Code writes per-project
  MCP server logs (`<project>/mcp-logs-<server>/<timestamp>.jsonl`).
  Measured on two real installs (2026-12-03): 2,821 files on one,
  4,609 on the other -- session-derived MCP traffic records that sit
  outside `~/.claude`, so no existing scan reached them. A fixture
  plants a dummy key in an MCP log and the mutation check confirms
  only the new pair fails when the wiring is removed. Real-home
  measurement (kohaku-01 install, `--only claude`): scanned files
  99 -> 4,708 (+4,609, exactly the MCP log tree); findings unchanged
  (the measured logs held no secret-shaped values).


- Four new detection patterns: GitLab personal access tokens
  (`glpat-…`), Hugging Face tokens (`hf_…`), JSON Web Tokens, and PEM
  private key headers (`-----BEGIN … PRIVATE KEY-----`). Session
  records routinely embed JWTs (auth logs, API traces) and pasted key
  blocks, but until now they only surfaced if they happened to sit
  behind a `Bearer` prefix or a named assignment. Fixtures plant
  dummy values for all four; on a real install the JWT pattern found
  live session tokens in Codex's `auth.json` that the existing
  patterns reported only as generic assignments.
- Codex `cache/` tree: per-server JSON caches written while
  resolving the apps/tools available to a session
  (`cache/codex_apps_tools/<hash>.json` and
  `cache/codex_apps_server_info/<hash>.json`, measured 2026-12-03 on
  two installs) are now scanned. Server definitions are
  session-derived records that can carry env values and auth
  headers, and the tree sits outside `sessions/`, so it was never
  reached. Real-home measurement: the two caches added 2 scanned
  files and one new generic-assignment finding on the measured
  install.


- Gemini top-level backup/temp copies: `state.json.bak` and
  `projects.json.<uuid>.tmp` sit next to the live top-level JSON
  records in `~/.gemini` on a real install (measured 2026-12-03) but
  were never scanned -- neither name ends in a plain `.json` suffix.
  They snapshot the same settings/state content as the live files
  (the same blind spot the `claude` target fixed for its own top
  level). The `gemini` target now also matches `.bak` / `.tmp`
  variants of top-level text records; fixtures plant dummy values
  in both shapes.


- Claude top-level temp copies: stale temp copies of top-level JSON
  records in `~/.claude` (names like `.credentials.json.tmp.<hash>`)
  were never scanned -- the name ends in the hash, not `.json`, and
  the backup pattern only covered `.bak`. Measured on a real install
  (2026-12-03): a 14,678-byte temp copy of the plaintext credential
  store itself, left behind weeks earlier. The `claude` target now
  also matches `.tmp` variants next to `.bak` ones; a fixture plants
  a dummy value in such a copy.

- claude-mem record-store coverage: `~/.claude-mem/state/` and
  `~/.claude-mem/work-view/` were never scanned, although both hold
  session-derived records — state/ holds hook-spool session payloads
  (`session_end-*.json`) and context-cache records, and work-view/
  holds generated views of the owner's own prompts and goals
  (`owner-prompts.md` / `owner-goals.json`). Measured on a real
  install (2026-12-03): 33 files under state/ and 50 under work-view/.
  The `claude-mem` target now walks both trees; fixtures plant dummy
  values in each. (`corpora/` and `run/` held no files on the
  measured install and stay out of scope.)
- Mem0 coverage: the Mem0 memory layer keeps its local state in
  `~/.mem0`, outside every agent directory, so no existing target
  ever reached it. Measured on a real install (2026-12-03) plus the
  installed package's own default configuration: `history.db` is a
  SQLite log of every memory ADD / UPDATE / DELETE holding the old
  and new memory text, and `config.json` sits at the top level. The
  new `mem0` target scans the top-level databases (incl. WAL) and
  text records; fixtures plant dummy values in both files.
- Aider coverage: Aider keeps its records as loose `~/.aider*` files
  in the home root (config with possible api-key entries, model
  settings, chat/input histories) and has no state directory, so no
  existing target ever reached them. The new `aider` target scans
  those home-root files (text suffixes only; the tags cache stays
  out of scope); fixtures plant dummy values in the conf, the chat
  history and the input history.
- Claude Code record-store coverage: `~/.claude/session-env/`,
  `~/.claude/state/` and `~/.claude/telemetry/` were never scanned,
  although all three hold session-derived records (per-session
  environment captures, JSON state records such as
  `mcp-discover-verdicts.json`, and queued telemetry event payloads
  that failed to send). Measured on two real installs (2026-12-03):
  state/ held a record file on both, telemetry/ held seven payload
  files on one. The `claude` target now walks all three trees;
  fixtures plant dummy values in each.
- Claude Code top-level backup coverage: timestamped backups of
  top-level records (e.g. `~/.claude/settings.json.bak-20261119-0423`,
  measured on a real install 2026-12-03) were never scanned, because
  their names end in `.bak-<timestamp>` instead of a plain text
  suffix — even though they snapshot the same env/config content as
  the live files. The `claude` target now also yields top-level
  files whose names carry a `.bak` marker after a text suffix; a
  fixture plants a dummy value in such a backup.
- Grok Build memory store coverage: `~/.grok/memory-v2/` (the
  `memory_state.sqlite` / `index.sqlite` store under `global/` and
  per-project subdirs) was never scanned, although it holds
  session-derived memory records. The `grok` target now walks the
  whole `memory-v2/` tree. Layout measured on a real install
  (2026-12-02); a fixture plants a dummy value in the SQLite store.
- Claude Code main config coverage: `~/.claude.json` (in the home
  root, outside `~/.claude`) was never scanned, even though
  timestamped backups of the same file under `~/.claude/backups/`
  were. The file holds user-scope and per-project `mcpServers`
  definitions whose `env` blocks commonly carry plaintext API keys;
  it is now scanned as part of the `claude` target. Layout measured
  on a real install (2026-12-02); a fixture plants a dummy value in
  an `mcpServers` env block of the live file.
- Antigravity CLI coverage: `~/.gemini/antigravity-cli` was never
  scanned (the Gemini CLI targets only reach `tmp/`, `history/` and
  top-level files of `~/.gemini`). The new target walks the
  `conversations/` databases, `log/` and `brain/` stores, and every
  top-level regular file — including `antigravity-oauth-token`, a
  plaintext OAuth token file whose name carries no suffix. Layout
  measured on a real install (2026-12-02); fixtures plant dummy values
  in each store, including a raw token in the suffix-less file.
- Grok Build coverage: `~/.grok` was never scanned. The new target
  walks the `sessions/`, `logs/` and `memtrace/` stores plus top-level
  SQLite databases and text records, including `auth.json` (the
  plaintext credential store) and `config.toml`. Layout measured on a
  real install (2026-12-02); fixtures plant dummy values in each store.
  Selectable via `--only antigravity` / `--only grok`.
- Cursor coverage: `~/.cursor` (the Cursor agent's home) was never
  scanned. The new target walks the `projects/` records (agent
  transcripts and the per-project `mcp-auth.json`), the `chats/`
  records, and top-level JSON state/config files (e.g.
  `cli-config.json`). `plugins/` and `skills-cursor/` hold code, not
  session records, and stay out of scope. Layout measured on a real
  install (2026-12-02); fixtures plant dummy values in each store.
  Selectable via `--only cursor`.
- Cursor CLI config coverage: the agent CLI keeps its login in
  `~/.config/cursor/auth.json` (plaintext `accessToken` /
  `refreshToken`), outside `~/.cursor`, so the Cursor target never
  reached it; it is now scanned as part of the same target.
  `~/.local/share/cursor-agent` holds only versioned program code and
  stays out of scope. Layout measured on a real install (2026-12-02);
  a fixture plants dummy tokens in the config `auth.json`.
- claude-mem coverage: `~/.claude-mem` (the Claude Code memory
  plugin's store, outside `~/.claude`) was never scanned. The new
  target scans the top-level databases (`claude-mem.db`,
  `work-view-reviews.db`) and text records (including
  `settings.json`), plus the `logs/`, `observer-sessions/`,
  `backups/` and `chroma/` stores. Layout measured on a real install
  (2026-12-02); fixtures plant dummy values in each store type.
  Selectable via `--only claude-mem`.

### Fixed

- Coverage missed whole record stores that sit next to the session trees
  (directory layout measured on a real install, 2026-12-02): Codex CLI
  `~/.codex/log/` and `~/.codex/shell_snapshots/` (captured shell
  environments), Claude Code `~/.claude/sessions/`,
  `~/.claude/shell-snapshots/` and `~/.claude/backups/` (timestamped
  copies of the main config; their file names carry no `.json` suffix),
  and Gemini CLI `~/.gemini/history/`. All are now walked recursively.
  Measured with new fixtures planting dummy values in each store: all six
  new (file, pattern) pairs were missed before the fix and are reported
  after it.
- Codex CLI coverage missed `~/.codex/auth.json`, the plaintext credential
  store (an API key, or OAuth tokens in ChatGPT sign-in mode): the Codex
  target list walked `sessions/` and the top-level SQLite databases only.
  Top-level text records (`.jsonl` / `.json` / `.txt` / `.md` / `.log`) are
  now scanned too, mirroring the Claude Code and Gemini CLI iterators.
  Measured with a new fixture planting both auth.json shapes (an
  `OPENAI_API_KEY` value and an `access_token` value): both were missed
  before the fix and are reported after it.

## [0.2.0] - 2026-11-29

### Added

- Gemini CLI coverage: `~/.gemini` session records are scanned
  (`tmp/<project>/chats` plus top-level text records), with a new
  `--only gemini` option.
- Human-readable output now starts with a one-line summary
  (`Summary: N secret-like leftover(s) in M file(s). ...`), so periodic
  checks can be read at a glance.

### Changed

- `generic_assignment` detection now covers token-style variable names:
  any prefixed name ending in a secret-bearing component — `*_TOKEN`,
  `api_token`, `auth_token`, and bare `token` assignments. These were a
  measured miss in v0.1.1 (e.g. `MY_SERVICE_TOKEN=...` was not reported),
  while `OPENAI_API_KEY=...` and JSON-escaped forms already matched.
  The value constraints (minimum length 20, restricted character set)
  are unchanged.

## [0.1.1] - 2026-11-29

### Added

- pip install option (`pip install git+https://github.com/dgtlchika/trace-leftover`).
- CI: the test suite runs on Linux, Windows and macOS.

## [0.1.0] - 2026-11-29

### Added

- Initial release: read-only, offline, masked scanner for secret-like
  leftovers in Codex CLI (`~/.codex`) and Claude Code (`~/.claude`)
  session records, including SQLite databases and WAL files.
- Detection patterns for OpenAI, Anthropic, GitHub, AWS, Slack and
  Google keys, Bearer tokens, and generic assignments.
