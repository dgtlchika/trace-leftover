#!/usr/bin/env python3
"""Generate a fake home directory with dummy secret-like strings planted in
Codex CLI / Claude Code / Gemini CLI / Antigravity CLI / Grok Build records.

All dummy values are assembled from fragments at runtime, so no complete
secret-shaped literal exists in this source file. Every value is fake
(repeated characters) and exists only to exercise the detector.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

# Dummy values, built from fragments on purpose (see module docstring).
DUMMIES: dict[str, str] = {
    "openai_api_key": "sk-" + "A" * 48,
    "anthropic_api_key": "sk-ant-" + "B" * 40,
    "github_token_classic": "ghp_" + "C" * 36,
    "github_token_fine_grained": "github_pat_" + "D" * 30,
    "github_token_oauth": "gho_" + "T" * 36,
    "aws_access_key_id": "AKIA" + "E" * 16,
    "slack_token": "xoxb-" + "1" * 12 + "-" + "F" * 12,
    "google_api_key": "AIza" + "G" * 35,
    "bearer_token": "H" * 40,
    "generic_assignment": "I" * 24,
    "generic_password": "J" * 24,
    "netrc_password": "Nr" * 12,
    "netrc_default_password": "Nd" * 12,
    "opennebula_auth_secret": "On" * 20,
    "msmtp_password": "Ms" * 12,
    "fetchmail_password": "Fm" * 12,
    "mailrc_password": "Mr" * 12,
    "mailrc_machine_password": "Mm" * 12,
    "clash_proxy_password": "Cl" * 12,
    "kafkactl_sasl_password": "Ks" * 12,
    "kafkactl_tls_passphrase": "Kt" * 12,
    "kafkactl_registry_password": "Kr" * 12,
    "cloudmonkey_apikey": "Ca" * 20,
    "cloudmonkey_secretkey": "Cs" * 20,
    "cloudmonkey_password": "Cw" * 12,
    "kodi_source_password": "Kd" * 12,
    "conda_token": "Ct" * 12,
    "conda_password": "Cp" * 12,
    "nix_token": "Nx" * 20,
    "paperspace_api_key": "Ps" * 20,
    "metaflow_service_auth_key": "Mf" * 20,
    "airflow_fernet_key": "Af" * 21 + "A=",
    "convox_auth_token": "Cv9x" * 9,
    "pip_index_password": "Pi" * 12,
    "pip_extra_index_password": "Px" * 12,
    "cdsapi_key": "123456:" + "Cd" * 20,
    "odbc_pwd": "Od" * 14,
    "s3fs_secret_access_key": "Sf" * 20,
    "onedrive_refresh_token": "0." + "On" * 60,
    "cachix_auth_token": "Ca" * 30,
    "cachix_signing_key": "mycache.cachix.org-1:" + "Ck" * 30,
    "openfaas_token": "YWRtaW46" + "Rm" * 28,
    "jenkins_cli_token": "11" + "a1b2c3d4" * 4,
    "semaphore_token": "Se" * 10,
    "kubelogin_id_token": "eyJ" + "a" * 20 + "." + "eyJ" + "b" * 30 + "." + "c" * 40,
    "kubelogin_refresh_token": "Rt" * 15,
    "matrix_commander_access_token": "syt_DummyToken1234567890abcdefghij",
    "twarc_consumer_key": "Ck1234567890abcd",
    "twarc_consumer_secret": "Cs1234567890abcdefghijklmnopqrstuv",
    "twarc_access_token": "1234567890-At1234567890abcdefghij",
    "twarc_access_token_secret": "As1234567890abcdefghijklmnopqrstuv",
    "twarc_bearer_token": "AAAAAAAAAAAAAAAAAAAAAAa1b2c3d4e5f6g7h8i9j0",
    "semgrep_api_token": "ab" * 32,
    "semgrep_guardian_token": "Gd" * 24,
    "ecmwfapi_key": "Ec" * 20,
    "twurl_consumer_key": "AbCdEfGhIjKlMnOpQrStUvWx",
    "twurl_consumer_secret": "Cs" * 25,
    "twurl_token": "1234567890-" + "Tw" * 20,
    "twurl_secret": "Ss" * 25,
    "cmus_passwd": "Cm" * 20,
    "ytdlp_password": "Yd" * 20,
    "mycli_dsn_password": "Mc" * 20,
    "pgcli_dsn_password": "Pg" * 20,
    "harlequin_password": "Hq" * 20,
    "sq_dsn_password": "Sq" * 20,
    "usql_dsn_password": "Uq" * 20,
    "meli_server_password": "Ml" * 20,
    "catgirl_password": "CgDummyPassZx9876543210",
    "nicotine_password": "NcDummyPassZx9876543210",
    "ncspot_auth_data": "TmNTcG90RHVtbXlBdXRoRGF0YVpoOTg3NjU0MzIxMA==",
    "homeassistant_refresh_token": "a1b2c3d4" * 16,
    "homeassistant_jwt_key": "e5f6a7b8" * 16,
    "pimsync_password": "PmDummyPassZx9876543210",
    "gandi_api_key": "GdDummyApiKeyZx9876543210Ab",
    "calcurse_caldav_password": "CcDummyPassZx9876543210",
    "davmail_password": "DmDummyStorePassZx9876",
    "infisical_vault_passphrase": "IfDummyVaultPassZx9876",
    "momento_api_key_v2": "MmDummyV2KeyZx9876AbCdEf",
    "vcluster_access_key": "VcDummyAccessKeyZx9876543210Ab",
    "argo_workflows_token": "Bearer <redacted>",
    "zapier_deploy_key": "ZpDummyDeployKeyAb9876543210XyZq",
    "kcadm_trustpass": "KcDummyTrustpass0123456789AbCd",
    "upbound_session_token": "UpDummySessionTokenZx9876543210AbCdEfGh",
    "codefresh_api_key": "CfDummyApiKeyZx9876543210Ab",
    "twitch_cli_secret": "TwDummyClientSecretZx98765",
    "electrum_xprv": "xprv9s21ZrQH143K" + "A" * 95,
    "electrum_seed": "abandon ability able about above absent absorb abstract absurd abuse access accident",
    "catgirl_sasl_password": "CgDummySaslQw1234567890",
    "senpai_password": "Sp" * 20,
    "sylpheed_password": "Sy" * 20,
    "slrn_password": "Sl" * 20,
    "tin_password": "Tn" * 20,
    "pan_password": "Pn" * 20,
    "bip_password": "Bp" * 20,
    "httpie_session_authorization": "Basic " + "QWx" * 12,
    "xh_session_authorization": "Bearer " + "Xh" * 20,
    "xh_session_cookie": "Xc" * 20,
    "xh_session_auth": "Xa" * 20,
    "cloudflared_tunnel_secret": "Q2" * 21 + "Q=",
    "remmina_password": "Rm" * 20,
    "dbeaver_blob": "Db" * 24,
    "sentinelhub_client_secret": "Sh" * 20,
    "mpd_password": "Mp" * 20,
    "ncmpc_password": "Np" * 20,
    "ncmpcpp_mpd_password": "Nc" * 20,
    "pianobar_password": "Pi" * 20,
    "vdirsyncer_password": "Vd" * 20,
    "taskd_credentials_key": "Tk9x-" * 8,
    "curlrc_password": "Cu9x-" * 8,
    "poezio_password": "Pz" * 20,
    "fdm_password": "Fd" * 20,
    "sublime_music_plaintext_secret": "Su" * 20,
    "mopidy_password": "Mo" * 20,
    "mongosh_uri_password": "Mo" * 20,
    "dbshell_uri_password": "Db" * 20,
    "flink_sql_history_password": "Fk" * 20,
    "impala_history_password": "Ip" * 20,
    "jboss_cli_history_password": "Jb" * 20,
    "ksh_history_password": "Ks" * 20,
    "cbq_history_password": "Cb" * 20,
    "rabbitmqadmin_password": "Rb" * 20,
    "psql_uri_password": "Ps" * 20,
    "irb_history_uri_password": "Rb" * 20,
    "irb_history_api_key": "Rk" * 20,
    "julia_history_uri_password": "Jl" * 20,
    "julia_history_api_key": "Jk" * 20,
    "r_history_uri_password": "Rl" * 20,
    "r_history_api_key": "Rk" * 20,
    "php_history_uri_password": "Ph" * 20,
    "fish_history_uri_password": "Fs" * 20,
    "fish_history_openai_key": "sk-" + "F" * 48,
    "nushell_history_uri_password": "Ns" * 20,
    "nushell_history_api_key": "Na" * 20,
    "elvish_history_uri_password": "El" * 20,
    "elvish_history_api_key": "Ea" * 20,
    "tcsh_history_uri_password": "Tc" * 20,
    "tcsh_history_api_key": "Ta" * 20,
    "ash_history_uri_password": "Ah" * 20,
    "ash_history_api_key": "Ai" * 20,
    "planck_history_uri_password": "Qp" * 20,
    "planck_history_api_key": "Qk" * 20,
    "evcxr_history_uri_password": "Ev" * 20,
    "evcxr_history_api_key": "Ek" * 20,
    "abs_history_uri_password": "Ab" * 20,
    "abs_history_api_key": "Ak" * 20,
    "coffee_history_uri_password": "Cb" * 20,
    "coffee_history_api_key": "Ck" * 20,
    "csharp_history_uri_password": "Cs" * 20,
    "csharp_history_api_key": "Ch" * 20,
    "libsql_history_uri_password": "Ls" * 20,
    "libsql_history_api_key": "Lq" * 20,
    "micropython_history_uri_password": "Mp" * 20,
    "micropython_history_api_key": "Mq" * 20,
    "gforth_history_uri_password": "Gf" * 20,
    "gforth_history_api_key": "Gk" * 20,
    "root_history_uri_password": "Rt" * 20,
    "root_history_api_key": "Rk" * 20,
    "kalker_history_uri_password": "Ka" * 20,
    "kalker_history_api_key": "Kk" * 20,
    "inim_history_uri_password": "In" * 20,
    "inim_history_api_key": "Ik" * 20,
    "jjs_history_uri_password": "Js" * 20,
    "jjs_history_api_key": "Jk" * 20,
    "lumo_history_uri_password": "Lu" * 20,
    "viro_history_uri_password": "Vi" * 20,
    "viro_history_api_key": "Vk" * 20,
    "qjs_history_uri_password": "Qj" * 20,
    "qjs_history_api_key": "Qk" * 20,
    "gsql_history_uri_password": "Gs" * 20,
    "gsql_history_api_key": "Gk" * 20,
    "ts_node_history_uri_password": "Ts" * 20,
    "ts_node_history_api_key": "Tk" * 20,
    "ybsql_history_uri_password": "Yb" * 20,
    "ybsql_history_api_key": "Yk" * 20,
    "radare2_history_bearer": "R2" * 20,
    "radare2_history_uri_password": "Rp" * 20,
    "radare2_history_api_key": "Rk" * 20,
    "http_prompt_history_bearer": "Hp" * 20,
    "http_prompt_history_api_key": "Hk" * 20,
    "frida_history_api_key": "Fk" * 20,
    "frida_history_uri_password": "Fu" * 20,
    "murex_history_api_key": "Mx" * 20,
    "murex_history_uri_password": "Mu" * 20,
    "ysqlsh_history_password": "Yp" * 20,
    "ysqlsh_history_uri_password": "Yu" * 20,
    "lua_history_uri_password": "Lp" * 20,
    "lua_history_api_key": "Lk" * 20,
    "cryptol_history_uri_password": "Cp" * 20,
    "cryptol_history_api_key": "Ck" * 20,
    "psci_history_uri_password": "Ps" * 20,
    "psci_history_api_key": "Pk" * 20,
    "nickel_history_uri_password": "Np" * 20,
    "nickel_history_api_key": "Nk" * 20,
    "spin_client_secret": "Sp" * 20,
    "spin_access_token": "Sa" * 20,
    "spin_refresh_token": "Sr" * 20,
    "spin_iap_secret": "Si" * 20,
    "regctl_pass": "Rp" * 20,
    "regctl_token": "Rt" * 20,
    "talos_ca": "Qa" * 120,
    "talos_crt": "Qc" * 120,
    "talos_key": "Tk" * 120,
    "talos_basic_password": "Tp" * 20,
    "tugboat_access_token": "Tt" * 20,
    "fennel_history_uri_password": "Fp" * 20,
    "fennel_history_openai_key": "sk-" + "E" * 48,
    "cri_history_uri_password": "Cp" * 20,
    "cri_history_api_key": "Ck" * 20,
    "bash_history_uri_password": "Bh" * 20,
    "bash_history_api_key": "Ba" * 20,
    "zsh_history_uri_password": "Zh" * 20,
    "zsh_history_api_key": "Za" * 20,
    "ansible_galaxy_token": "Ga" * 20,
    "pnpm_auth_token": "npm_" + "P" * 36,
    "yarn_auth_token": "npm_" + "Y" * 36,
    "hexpm_api_key": "9f8e7d6c" * 4,
    "leiningen_password": "Le" * 12,
    "lein_repl_history_uri_password": "Lr" * 20,
    "lein_repl_history_password": "Lp" * 20,
    "scilab_history_uri_password": "Sb" * 20,
    "scilab_history_api_key": "Sk" * 20,
    "gremlin_history_uri_password": "Gp" * 20,
    "gremlin_history_api_key": "Gk" * 20,
    "gap_history_uri_password": "Hp" * 20,
    "gap_history_api_key": "Hk" * 20,
    "gp_history_uri_password": "Qp" * 20,
    "gp_history_api_key": "Qk" * 20,
    "crash_history_password": "Cw" * 20,
    "ionosctl_password": "Iw" * 20,
    "ionosctl_token": "It" * 20,
    "stackit_token": "St" * 20,
    "coursier_password": "Cs" * 13,
    "ansible_cfg_token": "Gc" * 20,
    "xonsh_history_uri_password": "Xo" * 20,
    "xonsh_history_api_key": "Xa" * 20,
    "powershell_history_uri_password": "Ph" * 20,
    "powershell_history_api_key": "Pa" * 20,
    "ipython_history_uri_password": "Ip" * 20,
    "ipython_history_api_key": "Ia" * 20,
    "gdb_history_uri_password": "Gb" * 20,
    "gdb_history_api_key": "Ga" * 20,
    "lldb_history_uri_password": "Lp" * 20,
    "lldb_history_api_key": "Lk" * 20,
    "ammonite_history_uri_password": "Ap" * 20,
    "ammonite_history_api_key": "Ak" * 20,
    "psysh_history_uri_password": "Pp" * 20,
    "psysh_history_api_key": "Pk" * 20,
    "atuin_history_uri_password": "Au" * 20,
    "atuin_history_api_key": "At" * 20,
    "mcfly_history_uri_password": "Mf" * 20,
    "mcfly_history_api_key": "Mc" * 20,
    "swipl_history_uri_password": "Sw" * 20,
    "swipl_history_api_key": "Si" * 20,
    "erlang_history_uri_password": "Er" * 20,
    "erlang_history_api_key": "El" * 20,
    "racket_history_uri_password": "Rp" * 20,
    "racket_history_api_key": "Rk" * 20,
    "chez_history_uri_password": "Cz" * 20,
    "chez_history_api_key": "Ck" * 20,
    "octave_history_uri_password": "Ov" * 20,
    "octave_history_api_key": "Oa" * 20,
    "ghci_history_uri_password": "Hc" * 20,
    "ghci_history_api_key": "Ha" * 20,
    "groovysh_history_uri_password": "Gy" * 20,
    "groovysh_history_api_key": "Ga" * 20,
    "sqlite_history_uri_password": "Sq" * 20,
    "sqlite_history_uri_param": "Sp" * 20,
    "pry_xdg_history_uri_password": "Px" * 20,
    "pry_xdg_history_api_key": "Pk" * 20,
    "pry_history_uri_password": "Py" * 20,
    "pry_history_api_key": "Pa" * 20,
    "yacas_history_uri_password": "Yp" * 20,
    "yacas_history_api_key": "Ya" * 20,
    "qalc_history_uri_password": "Qp" * 20,
    "qalc_history_api_key": "Qa" * 20,
    "csi_history_uri_password": "Cp" * 20,
    "csi_history_api_key": "Ca" * 20,
    "gosh_history_uri_password": "Gp" * 20,
    "gosh_history_api_key": "Ga" * 20,
    "hy_history_uri_password": "Hp" * 20,
    "hy_history_api_key": "Ha" * 20,
    "macaulay2_history_uri_password": "Mp" * 20,
    "macaulay2_history_api_key": "Ma" * 20,
    "ksql_history_uri_password": "Kp" * 20,
    "ksql_history_api_key": "Ka" * 20,
    "pig_history_uri_password": "Pg" * 20,
    "pig_history_api_key": "Pa" * 20,
    "singular_history_uri_password": "Sg" * 20,
    "singular_history_api_key": "Sa" * 20,
    "numbat_history_uri_password": "Nb" * 20,
    "numbat_history_api_key": "Na" * 20,
    "idris_history_uri_password": "Id" * 20,
    "idris_history_api_key": "Ia" * 20,
    "gore_history_uri_password": "Go" * 20,
    "gore_history_api_key": "Gk" * 20,
    "gambit_history_uri_password": "Gb" * 20,
    "gambit_history_api_key": "Ga" * 20,
    "hilbish_history_uri_password": "Hb" * 20,
    "hilbish_history_api_key": "Hk" * 20,
    "osh_history_uri_password": "Os" * 20,
    "osh_history_api_key": "Ok" * 20,
    "ion_history_uri_password": "Io" * 20,
    "ion_history_api_key": "Ik" * 20,
    "basex_history_uri_password": "Bx" * 20,
    "basex_history_api_key": "Bk" * 20,
    "rakudo_history_uri_password": "Rk" * 20,
    "rakudo_history_api_key": "Ra" * 20,
    "litecli_history_uri_password": "Lc" * 20,
    "litecli_history_api_key": "La" * 20,
    "aws_shell_history_uri_password": "As" * 20,
    "aws_shell_history_api_key": "Aw" * 20,
    "osquery_history_uri_password": "Oq" * 20,
    "osquery_history_api_key": "Os" * 20,
    "bendsql_history_uri_password": "Bd" * 20,
    "bendsql_history_api_key": "Bs" * 20,
    "nebula_history_uri_password": "Ne" * 20,
    "nebula_history_api_key": "Nk" * 20,
    "edgedb_history_uri_password": "Eg" * 20,
    "edgedb_history_api_key": "Ek" * 20,
    "dbsqlcli_history_uri_password": "Ds" * 20,
    "dbsqlcli_history_api_key": "Dk" * 20,
    "yash_history_uri_password": "Yu" * 20,
    "yash_history_api_key": "Yk" * 20,
    "gfsh_history_uri_password": "Gf" * 20,
    "gfsh_history_api_key": "Gk" * 20,
    "fauna_history_uri_password": "Fu" * 20,
    "fauna_history_api_key": "Fn" * 20,
    "typedb_admin_history_uri_password": "Td" * 20,
    "typedb_admin_history_api_key": "Tk" * 20,
    "csvq_history_uri_password": "Cs" * 20,
    "csvq_history_api_key": "Ck" * 20,
    "limbo_history_uri_password": "Lm" * 20,
    "limbo_history_api_key": "Ln" * 20,
    "gdasql_history_uri_password": "Gd" * 20,
    "gdasql_history_api_key": "Gk" * 20,
    "fdbcli_history_uri_password": "Fd" * 20,
    "fdbcli_history_api_key": "Fk" * 20,
    "rqlite_history_uri_password": "Rq" * 20,
    "rqlite_history_api_key": "Rk" * 20,
    "mgconsole_history_uri_password": "Mg" * 20,
    "mgconsole_history_api_key": "Mk" * 20,
    "orientdb_history_uri_password": "Od" * 20,
    "orientdb_history_api_key": "Ok" * 20,
    "isql_history_uri_password": "Is" * 20,
    "isql_history_api_key": "Ik" * 20,
    "taos_history_uri_password": "Ts" * 20,
    "taos_history_api_key": "Ta" * 20,
    "ladybug_history_uri_password": "Lb" * 20,
    "ladybug_history_api_key": "Lk" * 20,
    "accumulo_history_uri_password": "Ap" * 20,
    "accumulo_history_api_key": "Ak" * 20,
    "less_history_uri_password": "Lp" * 20,
    "radian_history_uri_password": "Rp" * 20,
    "radian_history_api_key": "Rk" * 20,
    "croissant_history_uri_password": "Cp" * 20,
    "croissant_history_api_key": "Ck" * 20,
    "croissant_debugger_uri_password": "Cd" * 20,
    "quagga_vtysh_history_neighbor_password": "Qg" * 20,
    "quagga_vtysh_history_enable_password": "Qu" * 20,
    "vtysh_history_neighbor_password": "Vp" * 20,
    "vtysh_history_enable_password": "Ve" * 20,
    "j_history_conn_password": "Jc" * 20,
    "j_history_api_key": "Jg" * 20,
    "ansible_console_history_conn_password": "Ac" * 20,
    "ansible_console_history_api_key": "Ag" * 20,
    "msf_history_uri_password": "Mp" * 20,
    "msf_history_api_key": "Mk" * 20,
    "less_history_api_key": "Lk" * 20,
    "viminfo_uri_password": "Vp" * 20,
    "viminfo_api_key": "Vk" * 20,
    "kuzu_history_uri_password": "Kz" * 20,
    "kuzu_history_api_key": "Ku" * 20,
    "athenacli_history_uri_password": "Ac" * 20,
    "athenacli_history_api_key": "Ak" * 20,
    "vcli_history_uri_password": "Vc" * 20,
    "vcli_history_api_key": "Vk" * 20,
    "babashka_history_uri_password": "Bb" * 20,
    "babashka_history_api_key": "Bk" * 20,
    "lftp_history_uri_password": "Lf" * 20,
    "lftp_history_api_key": "Lk" * 20,
    "sqsh_history_uri_password": "Sq" * 20,
    "sqsh_history_api_key": "Sk" * 20,
    "php_history_api_key": "Pk" * 20,
    "node_history_uri_password": "Nd" * 20,
    "node_history_api_key": "Nk" * 20,
    "bun_repl_history_uri_password": "Bu" * 20,
    "bun_repl_history_api_key": "Bg" * 20,
    "deno_repl_history_uri_password": "Dn" * 20,
    "deno_repl_history_api_key": "Dk" * 20,
    "python_history_uri_password": "Py" * 20,
    "python_history_api_key": "Ph" * 20,
    "bpython_history_uri_password": "Bp" * 20,
    "bpython_history_api_key": "Bk" * 20,
    "ptpython_history_uri_password": "Pt" * 20,
    "ptpython_history_api_key": "Pk" * 20,
    "rediscli_auth_password": "Re" * 20,
    "iredis_history_password": "Ih" * 20,
    "valkey_history_password": "Vk" * 20,
    "henplus_history_password": "Hp" * 20,
    "sybase_isql_history_password": "Sy" * 20,
    "tclsh_history_password": "Tc" * 20,
    "xmaxima_history_password": "Xc" * 20,
    "gnuplot_history_password": "Gc" * 20,
    "arangosh_history_password": "Ag" * 20,
    "code_server_password": "Cs" * 20,
    "bazaar_password": "Bz" * 20,
    "cvs_password": "Cv" * 20,
    "flexget_password": "Fg" * 20,
    "spotifyd_password": "Sp" * 20,
    "authinfo_password": "@Ai" * 8,
    "mutt_password": "Mu" * 12,
    "neomutt_pass": "Nm" * 12,
    "offlineimap_password": "Oi" * 12,
    "mbsync_password": "Mb" * 12,
    "mpop_password": "Mp" * 12,
    "getmail_password": "Gm" * 12,
    "pidgin_password": "Pg" * 12,
    "weechat_password": "Wc" * 12,
    "irssi_password": "Ir" * 12,
    "hexchat_password": "Hx" * 12,
    "filezilla_password": "Fz" * 12,
    "lftp_password": "Lf" * 12,
    "mcabber_password": "Mc" * 12,
    "profanity_password": "Pr" * 12,
    "psi_password": "0123456789abcdef" * 3,
    "znc_password_hash": "0123456789abcdef" * 4,
    "sitecopy_password": "Sc" * 12,
    "davfs2_password": "Dv" * 12,
    "deluge_password": "Dl" * 12,
    "duckdb_uri_password": "Dk" * 20,
    "snowsql_password": "Sn" * 20,
    "snowsql_history_password": "Sw" * 20,
    "mysql_history_password": "Mh" * 20,
    "mariadb_history_password": "Ma" * 20,
    "clickhouse_history_password": "Ch" * 20,
    "cqlsh_history_password": "Cq" * 20,
    "beeline_history_password": "Be" * 20,
    "sqlline_history_password": "Sq" * 20,
    "impala_ldap_password": "Ip" * 20,
    "cypher_shell_history_password": "Cy" * 20,
    "vsql_history_password": "Vs" * 20,
    "cockroach_history_password": "Cr" * 20,
    "trino_history_password": "Tr" * 20,
    "presto_history_password": "Pr" * 20,
    "kotlin_history_password": "Kt" * 20,
    "kotlin_history_jdbc_password": "Kj" * 20,
    "scala_history_password": "Sc" * 20,
    "clj_history_password": "Cj" * 20,
    "utop_history_password": "Ut" * 20,
    "guile_history_password": "Gu" * 20,
    "pgcli_history_password": "Pg" * 20,
    "hive_history_password": "Hv" * 20,
    "iotdb_history_password": "Io" * 20,
    "mclient_history_password": "Mc" * 20,
    "mssqlcli_history_password": "Ms" * 20,
    "mycli_history_password": "Mh" * 20,
    "usql_history_password": "Uh" * 20,
    "influx_history_password": "Ix" * 20,
    "mysqlsh_history_password": "Ms" * 20,
    "sabnzbd_api_key": "5ab" + "cd" * 14 + "e",
    "nzbget_password": "Nz" * 12,
    "sonarr_api_key": "a1" * 16,
    "tautulli_api_key": "b2" * 16,
    "bazarr_api_key": "c3" * 16,
    "kavita_token_key": "d5" * 32,
    "bitcoin_rpcpassword": "Bt" * 12,
    "dcrd_rpcpass": "Dc" * 12,
    "borgmatic_passphrase": "Borg" + "Dummy" * 3,
    "obs_stream_key": "obs" + "-abcd" * 4,
    "jellyseerr_api_key": "a9" * 16,
    "akamai_client_secret": "Ak" * 12,
    "akamai_access_token": "At" * 12,
    "akamai_client_token": "Ct" * 12,
    "legendary_access_token": "eg1~" + "L" * 32,
    "legendary_refresh_token": "eg1~" + "R" * 32,
    "toot_access_token": "To" * 24,
    "toot_second_access_token": "T2" * 24,
    "aerc_url_password": "Ae" * 12,
    "overseerr_api_key": "b8" * 16,
    "newsboat_password": "nB7kQ2mX" * 4,
    "gallerydl_password": "g7Hk9mP2" * 4,
    "listenarr_api_key": "f7" * 16,
    "signal_db_key": "b6" * 32,
    "himalaya_raw_password": "Hm" * 16,
    "radarr_api_key": "d4" * 16,
    "lidarr_api_key": "e5" * 16,
    "prowlarr_api_key": "f6" * 16,
    "readarr_api_key": "a7" * 16,
    "mylar3_api_key": "b8" * 16,
    "whisparr_api_key": "c9" * 16,
    "lazylibrarian_api_key": "d0" * 16,
    "headphones_api_key": "d1" * 16,
    "sickchill_api_key": "d2" * 16,
    "couchpotato_api_key": "d3" * 16,
    "medusa_api_key": "d4" * 16,
    "plex_token": "PlexDummyToken123456",
    "navidrome_lastfm_secret": "e5" * 16,
    "notifiarr_api_key": "123e4567-e89b-42d3-a456-426614174000",
    "autobrr_session_secret": "AutobrrDummySessionSecret1234",
    "nzbhydra_api_key": "NzbHydraDummyKey1234567890",
    "transmission_rpc_password": "{" + "a1" * 20 + "TrSalt99",
    "qbittorrent_password_hash": "A" * 22 + "==" + ":" + "B" * 86 + "==",
    "syncthing_api_key": "sY7k" * 8,
    "gftp_password": "gftp-dummy-pass-1234",
    "yafc_bookmark_password": "Yb" * 10,
    "yafc_url_password": "Yc" * 10,
    "yafc_history_password": "Yd" * 10,
    "yafc_history_api_key": "Ye" * 20,
    "weex_password": "Wb" * 10,
    "weex_dir_password": "Wc" * 10,
    "w3m_password": "Wm" * 10,
    "visidata_history_uri_password": "Vp" * 20,
    "visidata_history_api_key": "Vk" * 20,
    "rpk_kafka_password": "Rk" * 20,
    "rpk_registry_password": "Rr" * 20,
    "dvc_s3_secret_key": "Ds" * 20,
    "dvc_webdav_password": "Dw" * 20,
    "earthly_github_password": "Ep" * 20,
    "earthly_gitlab_password": "Eq" * 20,
    "syft_registry_password": "Sp" * 20,
    "syft_registry_token": "St" * 20,
    "grype_registry_password": "Gp" * 20,
    "grype_registry_token": "Gt" * 20,
    "mise_env_api_token": "Mt" * 20,
    "mise_env_api_key": "Mk" * 20,
    "pet_gist_access_token": "Pt" * 20,
    "pet_gitlab_access_token": "Pl" * 20,
    "resticprofile_repository_password": "Rp" * 20,
    "resticprofile_aws_access_key_id": "AKIA" + "R7" * 8,
    "resticprofile_aws_secret_access_key": "Rs" * 20,
    "resticprofile_azure_account_key": "Az" * 22 + "==",
    "duplicacy_storage_password": "Dp" * 14,
    "duplicacy_s3_id": "AKIA" + "D7" * 8,
    "duplicacy_s3_secret": "Ds" * 20,
    "duplicacy_b2_key": "Db" * 20,
    "duplicacy_azure_key": "Da" * 20,
    "suwayomi_auth_password": "Sa" * 20,
    "suwayomi_socks_proxy_password": "Ss" * 20,
    "spotdl_client_secret": "Ss" * 16,
    "megatools_password": "Mm" * 12,
    "bundler_password": "Bb" * 12,
    "k6_token": "Kk" * 24,
    "conan_password": "Cc" * 12,
    "spacectl_key_secret": "Ss" * 20,
    "runpod_api_key": "rpa_" + "Rp" * 20,
    "daytona_access_token": "Dt" * 24,
    "lakefs_access_key_id": "AKIA" + "LF" * 8,
    "lakefs_secret_access_key": "Lf" * 22,
    "clevercloud_token": "Ct" * 24,
    "clevercloud_secret": "Cs" * 22,
    "serverless_access_key": "Sa" * 24,
    "serverless_license_key": "Sl" * 24,
    "ionic_user_token": "Iu" * 24,
    "koyeb_token": "Ky" * 32,
    "northflank_token": "Nf" * 32,
    "qovery_access_token": "Qv" * 32,
    "qovery_refresh_token": "Qr" * 32,
    "insomnia_env_api_key": "Ie" * 32,
    "insomnia_request_token": "Ir" * 32,
    "mkcert_ca_key_body": "Mk" * 32,
    "acquia_key": "Aq" * 32,
    "acquia_secret": "As" * 32,
    "astra_token": "AstraCS:" + "Aa" * 16 + ":" + "Bb" * 24,
    "storj_access_grant": "1" + "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8" * 8,
    "ionic_telemetry_token": "It" * 24,
    "spacectl_access_token": "Sa" * 30,
    "zrok_token": "Zz" * 18,
    "gotify_token": "Gg" * 20,
    "ntfy_token": "tk_" + "Tt" * 20,
    "immich_api_key": "Ii" * 20,
    "karakeep_api_key": "Kk" * 20,
    "jupyter_token": "Jt" * 24,
    "jupyter_password_salt": "Js" * 11,
    "jupyter_password_hash": "Jh" * 22,
    "duplicati_passphrase": "Du" * 14,
    "duplicati_s3_access_key_id": "AKIA" + "U7" * 8,
    "duplicati_s3_secret_access_key": "Ds" * 20,
    "duplicati_ftp_password": "Df" * 12,
    "duplicati_ssh_password": "Dn" * 12,
    "duplicati_authid": "Da" * 16,
    "rustic_prometheus_pass": "Rm" * 14,
    "rustic_repository_password": "Ru" * 14,
    "rustic_repository_key_mac": "Rk" * 12,
    "rustic_repository_key_random": "Rr" * 12,
    "rustic_repository_key_encrypt": "Re" * 20,
    "rustic_s3_access_key_id": "AKIA" + "U7" * 8,
    "rustic_s3_secret_access_key": "Rt" * 20,
    "autorestic_backend_key": "Ak" * 16,
    "autorestic_aws_access_key_id": "AKIA" + "A7" * 8,
    "autorestic_aws_secret_access_key": "As" * 20,
    "kopia_s3_access_key_id": "AKIA" + "K7" * 8,
    "kopia_s3_secret_access_key": "Kp" * 20,
    "mremoteng_connection_password": "Mg" * 18,
    "winscp_session_password": "W5" * 18,
    "beets_discogs_user_token": "Dt" * 20,
    "beets_spotify_client_secret": "Bs" * 20,
    "ncftp_password": "Tm" * 12,
    "ncftp_history_url_password": "Np" * 20,
    "ncftp_history_api_key": "Nk" * 20,
    "quassel_password": "Qu" * 12,
    "generic_prefixed_token": "K" * 24,
    "generic_api_token": "L" * 24,
    "generic_bare_token": "M" * 24,
    "codex_auth_access_token": "N" * 40,
    "gitlab_token": "glpat-" + "O" * 24,
    "huggingface_token": "hf_" + "P" * 34,
    "xai_api_key": "xai-" + "U" * 48,
    "npm_token": "npm_" + "V" * 36,
    "stripe_secret_key": "sk_" + "live_" + "W" * 32,
    "stripe_webhook_secret": "whsec_" + "X" * 32,
    "sendgrid_api_key": "SG." + "Y" * 22 + "." + "Z" * 43,
    "pypi_token": "pypi-" + "A" * 60,
    "groq_api_key": "gsk_" + "B" * 52,
    "perplexity_api_key": "pplx-" + "C" * 48,
    "replicate_api_token": "r8_" + "D" * 40,
    "teleport_key_body": "Tk" * 32,
    "xurl_client_secret": "Xs" * 32,
    "xurl_access_token": "Xa" * 24,
    "xurl_bearer_token": "AAAA" + "Xb" * 28,
    "coder_session_token": "Cs" * 16,
    "terminus_token": "Tt" * 21,
    "anyscale_cli_token": "As" * 21,
    "depot_api_token": "Dp" * 21,
    "truss_api_key": "Ts" * 21,
    "mmctl_auth_token": "mc34tl56" + "qr78st90" + "uv12wx34" + "yz",
    "madonctl_access_token": "Md" * 22,
    "bugwarrior_github_token": "Bw" * 20,
    "zuliprc_api_key": "Zu" * 16,
    "resend_api_key": "re_" + "E" * 32,
    "linear_api_key": "lin_api_" + "F" * 40,
    "notion_integration_token": "ntn_" + "1234567890" + "_" + "G" * 35,
    "twilio_api_key": "SK" + "a1" * 16,
    "discord_webhook_url": "https://discord.com/api/webhooks/" + "1" * 18 + "/" + "H" * 68,
    "slack_webhook_url": "https://hooks.slack.com/services/" + "T" + "1" * 10 + "/" + "B" + "2" * 10 + "/" + "I" * 24,
    "telegram_bot_token": "123456789" + ":" + "J" * 35,
    "nats_nkey_seed": "SU" + "K7" * 28,
    "database_connection_url": "postgres://" + "dbuser" + ":" + "P" * 20 + "@db.example.com:5432/app",
    "shopify_access_token": "shpat_" + "a1" * 16,
    "digitalocean_token": "dop_v1_" + "b2" * 32,
    "grafana_service_account_token": "glsa_" + "c3" * 20,
    "sourcehut_access_token": "a1b2c3d4" * 6,
    "elastic_cloud_api_key": "Ec" * 24,
    "b2_application_key": "B2" * 20,
    "temporal_api_key": "Tp" * 24,
    "ovh_application_secret": "Ov" * 24,
    "infracost_api_key": "ico-" + "a1b2c3d4" * 4,
    "lacework_api_secret": "_" + "a1b2c3d4e5" * 4,
    "hashicorp_vault_token": "hvs." + "d4" * 16,
    "openbao_token": "s." + "Ab1" * 8,
    "pgpass_password": "Qp" * 12,
    "pgservice_password": "Pg" * 20,
    "git_credentials_password": "Gc" * 12,
    "maven_settings_password": "Mv" * 12,
    "travis_config_access_token": "Tv" * 11,
    "civo_api_key": "Cv" * 24,
    "sanity_auth_token": "Sa" * 24,
    "appwrite_session_cookie": "Aw" * 24,
    "appwrite_api_key": "standard_" + "Ak" * 24,
    "convex_access_token": "Cx" * 24,
    "datadog_api_key": "a1b2c3d4" * 4,
    "ipfs_privkey": "CAESQ" + "aB1+" * 12 + "==",
    "stellar_secret_key": "S" + "A" * 55,
    "render_cli_token": "rnd_cli_" + "aB" * 12,
    "rancher_access_key": "token-" + "ab12" * 3,
    "rancher_secret_key": "Rk" * 20,
    "gitea_tea_token": "b2c3d4e5" * 5,
    "svn_simple_password": "Sv" * 12,
    "sentry_auth_token": "sntryu_" + "e5" * 32,
    "doppler_token": "dp.st.prd." + "f6" * 21,
    "planetscale_token": "pscale_tkn_" + "a7" * 20,
    "square_token": "sq0atp-" + "b8" * 11,
    "tailscale_token": "tskey-api-" + "c9" * 20,
    "supabase_access_token": "sbp_" + "d5" * 20,
    "langsmith_api_key": "lsv2_pt_" + "e6" * 16 + "_" + "f7" * 5,
    "figma_personal_access_token": "figd_" + "a9" * 20,
    "pinecone_api_key": "pcsk_" + "b1c2d3" + "_" + "F" * 63,
    "posthog_api_key": "phx_" + "c3" * 22,
    "new_relic_user_api_key": "NRAK-" + "d4" * 13 + "d",
    "databricks_token": "dapi" + "e5" * 16,
    "render_api_key": "rnd_" + "f6" * 14,
    "atlassian_api_token": "ATATT" + "3xFfGF0" + "a1" * 20,
    "airtable_personal_access_token": "pat" + "b2" * 7 + "." + "c3" * 32,
    "buildkite_api_token": "bkua_" + "a1" * 20,
    "sourcegraph_access_token": "sgp_" + "b2" * 8 + "_" + "c3" * 20,
    "openrouter_api_key": "sk-or-v1-" + "a1" * 32,
    "tavily_api_key": "tvly-" + "b2" * 20,
    "firecrawl_api_key": "fc-" + "c4" * 16,
    "postman_api_key": "PMAK-" + "d5" * 12 + "-" + "e6" * 17,
    "brevo_api_key": "xkeysib-" + "a1" * 24,
    "mailchimp_api_key": "b2" * 16 + "-us6",
    "hubspot_private_app_token": "pat-na1-" + "a1b2c3d4" + "-" + "e5f6" + "-" + "a7b8" + "-" + "c9d0" + "-" + "e1f2a3b4c5d6",
    "sonar_token": "squ_" + "f6" * 20,
    "onepassword_service_account_token": "ops_" + "e7" * 60,
    "modal_token_id": "ak-" + "a1" * 11,
    "modal_token_secret": "as-" + "b2" * 11,
    "contentful_personal_access_token": "CFPAT-" + "a1" * 25,
    "docker_hub_access_token": "dckr_pat_" + "f7" * 14,
    "slack_app_level_token": "xapp-1-" + "B2" * 6 + "-" + "c3" * 20,
    "gitlab_runner_token": "glrt-" + "a1" * 12,
    "deno_deploy_token": "ddp_" + "b2" * 18,
    "netlify_access_token": "nfp_" + "a1" * 20,
    "e2b_api_key": "e2b_" + "c3" * 20,
    "prefect_api_key": "pnu_" + "a1" * 18,
    "pulumi_access_token": "pul-" + "b2" * 20,
    "apify_api_token": "apify_api_" + "d6" * 20,
    "jina_api_key": "jina_" + "e7" * 28,
    "flyio_token": "fm2_" + "a1" * 20,
    "honeycomb_ingest_key": "hcaik_" + "b2" * 14,
    "circleci_personal_api_token": "CCIPAT_" + "a1B2c3D4e5F6g7H8i9J0kL" + "_" + "f7" * 20,
    "infisical_service_token": "st." + "a1b2c3d4e5" + "." + "Z9" * 16,
    "axiom_token": "xaat-" + "a1" * 14,
    "langfuse_secret_key": "sk-lf-" + "b2" * 18,
    "neon_api_key": "napi_" + "a1" * 32,
    "browserbase_api_key": "bb_live_" + "c3" * 14,
    "mailgun_api_key": "key-" + "a1" * 16,
    "fauna_secret": "fnAE" + "b2" * 20,
    "age_secret_key": "AGE-SECRET-KEY-1" + "QQ" * 29,
    "discord_bot_token": "A1" * 12 + "." + "B2c3D4" + "." + "e5" * 14,
    "dynatrace_api_token": "dt0c01." + "AB12" * 6 + "." + "CD34" * 16,
    "shippo_api_token": "shippo_live_" + "a1" * 20,
    "dropbox_short_lived_token": "sl." + "Ab1-_" * 27,
    "typeform_api_token": "tfp_" + "a1" * 20,
    "statsig_server_secret_key": "secret-" + "a1B2" * 10,
    "gitlab_deploy_token": "gldt-" + "a1B2c3D4e5" * 2,
    "flutterwave_secret_key": "FLWSECK_TEST-" + "a1" * 16 + "-X",
    "elevenlabs_api_key": "sk_" + "b2" * 24,
    "gitbook_api_token": "gb_api_" + "c4" * 20,
    "inngest_signing_key": "signkey-prod-" + "d5" * 24,
    "easypost_api_token": "EZAK" + "a1" * 27,
    "asana_personal_access_token": "1/" + "12345678901234" + ":" + "b2" * 16,
    "bitbucket_token": "ATBB" + "a1" * 16,
    "duffel_api_token": "duffel_test_" + "b2" * 21 + "c",
    "alibaba_access_key_id": "LTAI" + "a1" * 10,
    "tencent_secret_id": "AKID" + "b2" * 16,
    "heroku_api_key_v2": "HRKU-AA" + "a1" * 29,
    "xata_api_key": "xau_" + "b2" * 16,
    "hubspot_personal_access_key": "hUb5-" + "a1b2c3d4" * 5,
    "readme_api_key": "rdme_" + "c3" * 20,
    "frameio_api_token": "fio-u-" + "d4" * 32,
    "cerebras_api_key": "csk-" + "a1" * 24,
    "mapbox_secret_token": "sk.eyJhbGciOiJIUzI1NiJ9" + "." + "eyJ1IjoiZml4dHVyZSJ9" + "." + "c2ln" * 8,
    "mailersend_api_token": "mlsn." + "d4" * 20,
    "octopus_deploy_api_key": "API-" + "AB12" * 6 + "CD",
    "rubygems_api_token": "rubygems_" + "a1" * 24,
    "clojars_api_token": "CLOJARS_" + "a1" * 30,
    "scalingo_api_token": "tk-us-" + "b2" * 24,
    "razorpay_key_id": "rzp_live_" + "a1" * 7,
    "paddle_api_key": "pdl_live_apikey_" + "a1" * 13 + "_" + "b2" * 11 + "_" + "C3d",
    "stytch_secret": "secret-live-" + "a1B2-_" * 6 + "=",
    "liveblocks_secret_key": "sk_prod_" + "c3" * 20,
    "gocardless_api_token": "live_" + "a1-_" * 10,
    "artifactory_api_key": "AKCp" + "a1" * 34 + "Z",
    "launchdarkly_access_token": "sdk-" + "a1b2c3d4e5" * 4,
    "samsara_api_token": "samsara_api_" + "a1" * 20,
    "grafana_cloud_api_token": "glc_" + "a1B2" * 10,
    "gitlab_scoped_access_token": "glsoat-" + "c3" * 15,
    "planetscale_password": "pscale_pw_" + "d4" * 21 + "e",
    "infracost_api_token": "ico-" + "a1" * 16,
    "hashicorp_tf_api_token": "a1b2c3d4e5f6g7" + ".atlasv1." + "Z9" * 32 + "Z",
    "unkey_root_key": "unkey_" + "a1B2" * 6,
    "polar_access_token": "polar_oat_" + "c3D4" * 8,
    "defined_networking_api_token": "dnkey-" + "a1B2" * 6 + "c3" + "-" + "d4E5" * 13,
    "adafruit_io_key": "aio_" + "f6G7" * 7,
    "triggerdev_secret_key": "tr_prod_" + "a1B2" * 8,
    "dub_api_key": "dub_" + "c3D4" * 8,
    "nuget_api_key": "oy2" + "a1b2c3" * 7 + "d",
    "checkout_sandbox_secret_key": "sk_sbox_" + "e5F6" * 8,
    "clickup_personal_token": "pk_" + "12345678" + "_" + "AB12" * 9,
    "ghost_admin_api_key": "a1b2c3d4e5f6" * 2 + ":" + "b2" * 32,
    "braintree_access_token": "access_token$production$" + "a1b2c3d4" * 2 + "$" + "e5f6" * 8,
    "facebook_access_token": "EAACEdEose0cBA" + "Ab1" * 12,
    "google_oauth_access_token": "ya29." + "aB1_" * 10,
    "fireworks_api_key": "fw_" + "aB1c" * 8,
    "huggingface_org_token": "api_org_" + "dE2f" * 8,
    "okta_access_token": "00" + "aB3_" * 10,
    "adobe_client_secret": "p8e-" + "aB1c" * 8,
    "microsoft_teams_webhook_url": (
        "https://fixture.webhook.office.com/webhookb2/"
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        "@11111111-2222-3333-4444-555555555555"
        "/IncomingWebhook/" + "a1" * 16
        + "/99999999-8888-7777-6666-555555555555"
    ),
    "google_oauth_client_secret": "GOCSPX-" + "aB1-" * 7,
    "slack_configuration_access_token": "xoxe.xoxp-1-" + "AB12" * 40,
    "slack_configuration_refresh_token": "xoxe-1-" + "CD34" * 37,
    "supabase_secret_key": "sb_secret_" + "G7" * 20,
    "gitlab_oauth_application_secret": "gloas-" + "aB1-" * 8,
    "nylas_api_key": "nyk_v0_" + "aB1-" * 8,
    "riot_games_api_key": "RGAPI-" + "12345678-1234-1234-1234-" + "123456789abc",
    "pubnub_secret_key": "sec-c-" + "aB1-" * 12,
    "deepl_api_free_key": "12345678-1234-1234-1234-" + "123456789abc" + ":fx",
    "harness_api_token": "pat." + "A1" * 11 + "." + "B2" * 12 + "." + "C3" * 10,
    "gitlab_feed_token": "glft-" + "dE3_" * 6,
    "wandb_api_key": "wandb_v1_" + "aB1_-" * 12,
    "intercom_access_token": "dG9rO" + "cD3_" * 14,
    "fastmail_api_token": "fmu1-" + "aB1-" * 10,
    "scaleway_secret_key": "12345678-1234-1234-1234-" + "123456789abc",
    "cloudflare_api_token": "cfut_" + "aB1-" * 12,
    "upstash_qstash_signing_key": "sig_" + "cD2" * 10,
    "hetzner_cloud_api_token": "aB1" * 21 + "Z",
    "datadog_api_key": "0123456789abcdef" * 2,
    "rapidapi_access_token": "a1b2c3d4e5" * 5,
    "sendbird_access_token": "0123456789abcdef" * 2 + "01234567",
    "linode_api_token": "0123456789abcdef" * 4,
    "snyk_api_token": "12345678-1234-1234-1234-" + "123456789abc",
    "snyk_config_api_token": "f1234567-89ab-4cde-8f01-" + "23456789abcd",
    "codecov_access_token": "87654321-4321-4321-4321-" + "cba987654321",
    "opsgenie_api_key": "11112222-3333-4444-5555-" + "666677778888",
    "toggl_api_token": "abcdef0123456789" * 2,
    "gitlab_incoming_mail_token": "glimt-" + "aB1_" * 6 + "Z",
    "cohere_api_token": "aB3" * 13 + "Z",
    "fastly_api_token": "aB1_-xY9" * 4,
    "zendesk_api_token": "0123456789abcdef" * 2 + "01234567",
    "pagerduty_api_token": "aB1xY2zW" * 2 + "aB1x",
    "algolia_api_key": "fedcba9876543210" * 2,
    "klaviyo_private_api_key": "pk_" + "AbC123" + "_" + "0123456789abcdef" * 2 + "01",
    "braze_api_key": "22223333-4444-5555-6666-" + "777788889999",
    "etsy_access_token": "ab12cd34" + "ef56gh78" + "ij90kl12",
    "mattermost_access_token": "mn34op56" + "qr78st90" + "uv12wx34" + "yz",
    "imagekit_private_key": "private_" + "aB1cD2eF" * 4,
    "postmark_api_token": "13572468-1357-2468-1357-" + "246813579abc",
    "ably_api_key": "aB1cD2" + "." + "eF3gH4" + ":" + "iJ5kL6mN7oP8qR9sT0uV",
    "lob_api_key": "live_" + "0123456789abcdef" * 2 + "012",
    "finnhub_access_token": "ab12cd34" + "ef56gh78" + "ij90",
    "twitch_api_token": "a1b2c3d4e5" * 3,
    "messagebird_access_key": "m1b2c3d4e5" * 2 + "f6g7h",
    "flickr_access_token": "f1l2i3c4k5" * 3 + "ab",
    "meraki_api_key": "0123456789abcdef" * 2 + "01234567",
    "wakatime_api_key": "waka_" + "12345678-1234-4234-8234-" + "123456789abc",
    "coinbase_access_token": "a1b2c3d4" * 8,
    "gitter_access_token": "g1t2e3r4" * 5,
    "confluent_secret_key": "c1o2n3f4" * 8,
    "new_relic_browser_api_token": "NRJS-" + "0123456789abcdef" + "abc",
    "bitwarden_access_token": "0." + "12345678-1234-4234-8234-" + "123456789abc" + "." + "A1b2C3d4" * 4 + ":" + "MDEyMzQ1Njc4OWFiY2RlZg==",
    "jenkins_api_token": "11" + "0123456789abcdef" * 2,
    "kraken_access_token": "kR4k" * 21,
    "sumologic_access_token": "s1u2m3o4" * 8,
    "onesignal_api_key": "os_v2_app_" + "oN3s" * 16,
    "sidekiq_sensitive_url": "https://" + "cafebabe" + ":" + "deadbeef" + "@gems.contribsys.com",
    "clickhouse_cloud_secret_key": "4b1d" + "cL1c" * 9 + "Ab",
    "maxmind_license_key": "aB1cD2" + "_" + "eF3gH4" * 4 + "iJ5kL" + "_mmk",
    "plaid_secret_key": "pL41dS3cr3t" * 2 + "pL41dS3c",
    "travisci_access_token": "tR4v1s" * 3 + "tR4v",
    "intra42_client_secret": "s-s4t2ud-" + "0123456789abcdef" * 4,
    "finicity_api_token": "a1b2c3d4" * 4,
    "authress_access_key": "sc_" + "a1B2c3D4e5" + "." + "f6G7" + "." + "acc_" + "h8I9j0K1l2" + "." + "m3N4" * 10,
    "droneci_access_token": "dR0n" * 8,
    "openshift_user_token": "sha256~" + "a1B2" * 10 + "a1B",
    "azure_ad_client_secret": "aB3" + "7" + "Q~" + "cD4~" * 8,
    "linkedin_client_secret": "l1nk" * 4,
    "facebook_app_secret": "f00d" * 8,
    "beamer_api_token": "b_" + "b34m" * 11,
    "yandex_api_key": "AQVN" + "y4nd" * 9,
    "digitalocean_refresh_token": "dor_v1_" + "a1b2c3d4e5f60718" * 4,
    "artifactory_reference_token": "cmVmd" + "a1B2c3" * 9 + "a1B2c",
    "trello_access_token": "tR31" * 8,
    "jfrog_api_key": "jF73" * 18 + "j",
    "kucoin_access_token": "a1b2c3d4" * 3,
    "freshbooks_access_token": "a1b2" * 16,
    "kucoin_secret_key": "a1b2c3d4" + "-" + "e5f6" + "-" + "a7b8" + "-" + "c9d0" + "-" + "e1f2a3b4c5d6",
    "bittrex_access_token": "b1T2" * 8,
    "looker_client_secret": "l0Ok" * 6,
    "dropbox_long_lived_token": "a1b2c3d4e5f" + "A" * 10 + "g6h7" * 10 + "g6h",
    "bitbucket_client_secret": "b1T2" * 16,
    "twitter_api_secret": "tw1T" * 12 + "tw",
    "contentful_delivery_api_token": "c0nt" * 10 + "c0n",
    "discord_client_secret": "d1Sc" * 8,
    "cloudflare_global_api_key": "a1b2c3d4" * 4 + "e5f6a",
    "asana_client_secret": "a5an" * 8,
    "alibaba_secret_key": "a11b" * 7 + "a1",
    "cloudflare_origin_ca_key": "v1.0-" + "a1b2c3d4" * 3 + "-" + "e5f6" * 36 + "e5",
    "new_relic_insert_key": "NRII-" + "a1b2c3d4" * 4,
    "onepassword_secret_key": "A3-" + "A1B2C3" + "-" + "D4E5F6G7H8I" + "-" + "J9K0L" + "-" + "M1N2O" + "-" + "P3Q4R",
    "solana_keypair_secret": "[" + ",".join(str((i * 37 + 11) % 256) for i in range(64)) + "]",
    "sui_keystore_secret": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g",
    "aptos_private_key_secret": "ed25519-priv-0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "near_private_key_secret": "ed25519:6HUfr3ERcozBNZkw8KWht5GTeq2DQbnyAMYjv7JVgs4FSdp1CPamx9LXiu6HUfr3ERcozBNZkw8KWht5GTeq2DQb",
    "flow_private_key_secret": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "avalanche_private_key_secret": "a1b2c3d4" * 8,
    "tezos_secret_key_secret": "edsk3gUfUPyBSfrS9CCgmCiQsTCHGkviBDusMxDJstFtojtc1zcpsh",
    "lotus_private_key_secret": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    "vastai_api_key": "0123456789abcdef" * 4,
    "perforce_ticket": "0123456789abcdef" * 2,
    "adafruit_api_key": "a1b2c3d4" * 4,
    "heroku_api_key": "1a2b3c4d" + "-" + "5e6f" + "-" + "4a5b" + "-" + "8c7d" + "-" + "9e0f1a2b3c4d",
    "linear_client_secret": "f0e1d2c3" * 4,
    "bugsnag_api_key": "b9a5" * 8,
    "rollbar_access_token": "a1b2c3d4" * 4,
    "gitlab_pipeline_trigger_token": "glptt-" + "a1b2c3d4" * 5,
    "jfrog_identity_token": "j1f2" * 16,
    "gitlab_kubernetes_agent_token": "glagent-" + "a1B2c3_-" * 6 + "d4",
    "settlemint_application_access_token": "sm_aat_" + "a1B2c3D4" * 2,
    "gitlab_session_cookie": "_gitlab_session=" + "a1b2c3d4" * 4,
    "settlemint_personal_access_token": "sm_pat_" + "a1B2c3D4" * 2,
    "gitlab_feature_flag_client_token": "glffct-" + "a1B2_-" * 3 + "c3",
    "settlemint_service_access_token": "sm_sat_" + "a1B2c3D4" * 2,
    "aws_bedrock_long_lived_api_key": "ABSK" + "aB1/" * 30,
    "plaid_api_token": "access-sandbox-" + "a1b2c3d4" + "-" + "e5f6" + "-" + "a7b8" + "-" + "c9d0" + "-" + "e1f2a3b4c5d6",
    "sumologic_access_id": "su" + "a1B2c3D4e5F6",
    "aws_bedrock_short_lived_api_key": "bedrock-api-key-" + "YmVkcm9jay5h" * 4,
    "mailgun_signing_key": "a1b2c3d4" * 4 + "-" + "e5f6a7b8" + "-" + "c9d0e1f2",
    "iterable_api_key": "a1b2c3d4" * 4,
    "alchemy_api_key": "alcht_" + "aB1c" * 8,
    "finicity_client_secret": "g1h2i3j4k5l6m7n8o9p0",
    "twitter_access_token": "123456789012345678" + "-" + "aB1c" * 7 + "dE",
    "vercel_access_token": "aB1c" * 6,
    "railway_api_token": "a1b2c3d4" + "-" + "e5f6" + "-" + "a7b8" + "-" + "c9d0" + "-" + "e1f2a3b4c5d6",
    "webflow_api_token": "a1b2c3d4" * 8,
    "todoist_api_token": "e5f6a7b8" * 5,
    "privateai_api_token": "a1b2c3d4" * 4,
    "nytimes_access_token": "e5f6a7b8" * 4,
    "twitter_bearer_token": "A" * 22 + "aB1c" * 22,
    "facebook_page_access_token": "EAAC" + "aB1" * 40,
    "gitlab_runner_registration_token": "GR1348941" + "a1B2_-" * 3 + "c3",
    "squarespace_access_token": "a1b2c3d4" + "-" + "e5f6" + "-" + "a7b8" + "-" + "c9d0" + "-" + "e1f2a3b4c5d6",
    "ngrok_authtoken": "2" + "aB1" * 8 + "CD" + "_" + "eF2" * 7,
    "gitlab_ci_build_token": "glcbt-" + "cD2_" * 8,
    "woocommerce_consumer_key": "ck_" + "a1" * 20,
    "woocommerce_consumer_secret": "cs_" + "b2" * 20,
    "voyage_api_key": "pa-" + "b2" * 20,
    "cloudinary_url": "cloudinary://" + "123456789012345" + ":" + "aB3-" * 7 + "@fixturecloud",
    # JWT assembled from its three base64url segments; the header and
    # payload segments start with the base64url encoding of '{"'.
    "jwt_token": "eyJ" + "Q" * 12 + "." + "eyJ" + "R" * 12 + "." + "S" * 24,
    "cloudfoundry_refresh_token": "cF9refresh" * 4,
    "pachyderm_session_token": "pAch9session" * 3,
    "newrelic_api_key": "NRAK-" + "nR9dummykey" * 3,
    "gitlab_runner_token": "glrt-" + "gL9dummyToken" * 2,
    "docker_registry_auth": "a1B2c3D4" * 5,
    "helm_repository_password": "Hp" * 20,
    "private_key_block": "-----BEGIN " + "OPENSSH" + " PRIVATE KEY-----",
}


def _jsonl_line(text: str) -> str:
    return json.dumps({"type": "message", "content": text}) + "\n"


def build_fixture_home(root: Path) -> dict[str, str]:
    """Create the fixture tree under `root`. Returns DUMMIES."""
    kafkactl = root / ".config" / "kafkactl" / "config.yml"
    kafkactl.parent.mkdir(parents=True)
    kafkactl.write_text(
        "contexts:\n"
        "  local:\n"
        "    brokers:\n"
        "      - localhost:9092\n"
        "  remote:\n"
        "    sasl:\n"
        "      password: " + DUMMIES["kafkactl_sasl_password"] + "\n"
        "    tls:\n"
        "      certKeyPassphrase: " + DUMMIES["kafkactl_tls_passphrase"] + "\n"
        "    registry:\n"
        "      password: " + DUMMIES["kafkactl_registry_password"] + "\n",
        encoding="utf-8",
    )
    # --- Codex: session rollout JSONL -------------------------------------
    codex_sessions = root / ".codex" / "sessions" / "2026" / "01" / "01"
    codex_sessions.mkdir(parents=True)
    rollout = codex_sessions / "rollout-fixture.jsonl"
    rollout.write_text(
        _jsonl_line(f"my key is {DUMMIES['openai_api_key']} please use it")
        + _jsonl_line(f"and also {DUMMIES['anthropic_api_key']}")
        + _jsonl_line(f"token: {DUMMIES['github_token_classic']}")
        + _jsonl_line(f"aws key {DUMMIES['aws_access_key_id']} in env")
        + _jsonl_line(f"Authorization: Bearer {DUMMIES['bearer_token']}")
        + _jsonl_line(f"config: api_key = \"{DUMMIES['generic_assignment']}\"")
        + _jsonl_line(f"hf token {DUMMIES['huggingface_token']} for the hub")
        + _jsonl_line(f"oauth token {DUMMIES['github_token_oauth']} from gh auth")
        + _jsonl_line(f"npm publish used {DUMMIES['npm_token']} in ci")
        + _jsonl_line(f"stripe key {DUMMIES['stripe_secret_key']} for checkout")
        + _jsonl_line(f"webhook secret {DUMMIES['stripe_webhook_secret']} for endpoint")
        + _jsonl_line(f"sendgrid key {DUMMIES['sendgrid_api_key']} for mail")
        + _jsonl_line(f"pypi token {DUMMIES['pypi_token']} for upload")
        + _jsonl_line(f"groq key {DUMMIES['groq_api_key']} for inference")
        + _jsonl_line(f"perplexity key {DUMMIES['perplexity_api_key']} for search")
        + _jsonl_line(f"replicate token {DUMMIES['replicate_api_token']} for models")
        + _jsonl_line(f"resend key {DUMMIES['resend_api_key']} for mail")
        + _jsonl_line(f"linear key {DUMMIES['linear_api_key']} for issues")
        + _jsonl_line(f"notion token {DUMMIES['notion_integration_token']} for docs")
        + _jsonl_line(f"twilio key {DUMMIES['twilio_api_key']} for sms")
        + _jsonl_line(f"notify via {DUMMIES['discord_webhook_url']} please")
        + _jsonl_line(f"slack notify via {DUMMIES['slack_webhook_url']} please")
        + _jsonl_line(f"telegram bot {DUMMIES['telegram_bot_token']} for alerts")
        + _jsonl_line(f"nats seed {DUMMIES['nats_nkey_seed']} for the cluster")
        + _jsonl_line(f"database url {DUMMIES['database_connection_url']} for the app")
        + _jsonl_line(f"shopify token {DUMMIES['shopify_access_token']} for the store")
        + _jsonl_line(f"digitalocean token {DUMMIES['digitalocean_token']} for infra")
        + _jsonl_line(f"grafana token {DUMMIES['grafana_service_account_token']} for dashboards")
        + _jsonl_line(f"vault token {DUMMIES['hashicorp_vault_token']} for secrets")
        + _jsonl_line(f"sentry token {DUMMIES['sentry_auth_token']} for releases")
        + _jsonl_line(f"doppler token {DUMMIES['doppler_token']} for secrets")
        + _jsonl_line(f"planetscale token {DUMMIES['planetscale_token']} for the database")
        + _jsonl_line(f"square token {DUMMIES['square_token']} for payments")
        + _jsonl_line(f"tailscale key {DUMMIES['tailscale_token']} for the tailnet")
        + _jsonl_line(f"supabase token {DUMMIES['supabase_access_token']} for the project")
        + _jsonl_line(f"langsmith key {DUMMIES['langsmith_api_key']} for tracing")
        + _jsonl_line(f"figma token {DUMMIES['figma_personal_access_token']} for design")
        + _jsonl_line(f"pinecone key {DUMMIES['pinecone_api_key']} for vectors")
        + _jsonl_line(f"posthog key {DUMMIES['posthog_api_key']} for analytics")
        + _jsonl_line(f"new relic key {DUMMIES['new_relic_user_api_key']} for observability")
        + _jsonl_line(f"databricks token {DUMMIES['databricks_token']} for the workspace")
        + _jsonl_line(f"render key {DUMMIES['render_api_key']} for deploys")
        + _jsonl_line(f"atlassian token {DUMMIES['atlassian_api_token']} for jira")
        + _jsonl_line(f"airtable token {DUMMIES['airtable_personal_access_token']} for the base")
        + _jsonl_line(f"buildkite token {DUMMIES['buildkite_api_token']} for ci")
        + _jsonl_line(f"sourcegraph token {DUMMIES['sourcegraph_access_token']} for code search")
        + _jsonl_line(f"openrouter key {DUMMIES['openrouter_api_key']} for the gateway")
        + _jsonl_line(f"tavily key {DUMMIES['tavily_api_key']} for web search")
        + _jsonl_line(f"firecrawl key {DUMMIES['firecrawl_api_key']} for scraping")
        + _jsonl_line(f"postman key {DUMMIES['postman_api_key']} for api testing")
        + _jsonl_line(f"brevo key {DUMMIES['brevo_api_key']} for mail")
        + _jsonl_line(f"mailchimp key {DUMMIES['mailchimp_api_key']} for audiences")
        + _jsonl_line(f"hubspot token {DUMMIES['hubspot_private_app_token']} for crm")
        + _jsonl_line(f"sonar token {DUMMIES['sonar_token']} for code quality")
        + _jsonl_line(f"onepassword token {DUMMIES['onepassword_service_account_token']} for vault automation")
        + _jsonl_line(f"contentful token {DUMMIES['contentful_personal_access_token']} for the cms")
        + _jsonl_line(f"docker hub token {DUMMIES['docker_hub_access_token']} for image pushes")
        + _jsonl_line(f"slack app token {DUMMIES['slack_app_level_token']} for socket mode")
        + _jsonl_line(f"gitlab runner token {DUMMIES['gitlab_runner_token']} for ci")
        + _jsonl_line(f"deno deploy token {DUMMIES['deno_deploy_token']} for deploys")
        + _jsonl_line(f"netlify token {DUMMIES['netlify_access_token']} for site deploys")
        + _jsonl_line(f"e2b key {DUMMIES['e2b_api_key']} for sandboxes")
        + _jsonl_line(f"prefect key {DUMMIES['prefect_api_key']} for flows")
        + _jsonl_line(f"pulumi token {DUMMIES['pulumi_access_token']} for stacks")
        + _jsonl_line(f"apify token {DUMMIES['apify_api_token']} for actors")
        + _jsonl_line(f"jina key {DUMMIES['jina_api_key']} for reader")
        + _jsonl_line(f"fly token {DUMMIES['flyio_token']} for deploys")
        + _jsonl_line(f"honeycomb key {DUMMIES['honeycomb_ingest_key']} for telemetry")
        + _jsonl_line(f"circleci token {DUMMIES['circleci_personal_api_token']} for ci")
        + _jsonl_line(f"infisical token {DUMMIES['infisical_service_token']} for secrets")
        + _jsonl_line(f"axiom token {DUMMIES['axiom_token']} for telemetry")
        + _jsonl_line(f"langfuse key {DUMMIES['langfuse_secret_key']} for tracing")
        + _jsonl_line(f"neon key {DUMMIES['neon_api_key']} for database")
        + _jsonl_line(f"browserbase key {DUMMIES['browserbase_api_key']} for browsers")
        + _jsonl_line(f"mailgun key {DUMMIES['mailgun_api_key']} for mail")
        + _jsonl_line(f"fauna secret {DUMMIES['fauna_secret']} for the database")
        + _jsonl_line(f"age key {DUMMIES['age_secret_key']} for backups")
        + _jsonl_line(f"discord bot token {DUMMIES['discord_bot_token']} for the bot")
        + _jsonl_line(f"dynatrace token {DUMMIES['dynatrace_api_token']} for telemetry")
        + _jsonl_line(f"shippo token {DUMMIES['shippo_api_token']} for shipping")
        + _jsonl_line(f"dropbox token {DUMMIES['dropbox_short_lived_token']} for files")
        + _jsonl_line(f"typeform token {DUMMIES['typeform_api_token']} for forms")
        + _jsonl_line(f"statsig key {DUMMIES['statsig_server_secret_key']} for flags")
        + _jsonl_line(f"gitlab deploy token {DUMMIES['gitlab_deploy_token']} for clones")
        + _jsonl_line(f"flutterwave secret {DUMMIES['flutterwave_secret_key']} for payments")
        + _jsonl_line(f"elevenlabs key {DUMMIES['elevenlabs_api_key']} for voices")
        + _jsonl_line(f"gitbook token {DUMMIES['gitbook_api_token']} for docs")
        + _jsonl_line(f"inngest signing key {DUMMIES['inngest_signing_key']} for workflows")
        + _jsonl_line(f"easypost key {DUMMIES['easypost_api_token']} for shipping")
        + _jsonl_line(f"asana token {DUMMIES['asana_personal_access_token']} for tasks")
        + _jsonl_line(f"bitbucket token {DUMMIES['bitbucket_token']} for repos")
        + _jsonl_line(f"duffel token {DUMMIES['duffel_api_token']} for flights")
        + _jsonl_line(f"alibaba key {DUMMIES['alibaba_access_key_id']} for cloud")
        + _jsonl_line(f"tencent id {DUMMIES['tencent_secret_id']} for cloud")
        + _jsonl_line(f"heroku key {DUMMIES['heroku_api_key_v2']} for deploys")
        + _jsonl_line(f"xata key {DUMMIES['xata_api_key']} for database")
        + _jsonl_line(f"readme key {DUMMIES['readme_api_key']} for docs")
        + _jsonl_line(f"frameio token {DUMMIES['frameio_api_token']} for video")
        + _jsonl_line(f"cerebras key {DUMMIES['cerebras_api_key']} for inference")
        + _jsonl_line(f"mapbox token {DUMMIES['mapbox_secret_token']} for maps")
        + _jsonl_line(f"mailersend token {DUMMIES['mailersend_api_token']} for mail")
        + _jsonl_line(f"octopus key {DUMMIES['octopus_deploy_api_key']} for deploys")
        + _jsonl_line(f"rubygems token {DUMMIES['rubygems_api_token']} for gem push")
        + _jsonl_line(f"clojars token {DUMMIES['clojars_api_token']} for deploy")
        + _jsonl_line(f"scalingo token {DUMMIES['scalingo_api_token']} for deploys")
        + _jsonl_line(f"razorpay key {DUMMIES['razorpay_key_id']} for checkout")
        + _jsonl_line(f"paddle key {DUMMIES['paddle_api_key']} for billing")
        + _jsonl_line(f"stytch secret {DUMMIES['stytch_secret']} for auth")
        + _jsonl_line(f"liveblocks key {DUMMIES['liveblocks_secret_key']} for realtime")
        + _jsonl_line(f"gocardless token {DUMMIES['gocardless_api_token']} for billing")
        + _jsonl_line(f"artifactory key {DUMMIES['artifactory_api_key']} for artifacts")
        + _jsonl_line(f"launchdarkly token {DUMMIES['launchdarkly_access_token']} for flags")
        + _jsonl_line(f"samsara token {DUMMIES['samsara_api_token']} for fleet")
        + _jsonl_line(f"grafana cloud token {DUMMIES['grafana_cloud_api_token']} for dashboards")
        + _jsonl_line(f"gitlab scoped token {DUMMIES['gitlab_scoped_access_token']} for ci")
        + _jsonl_line(f"planetscale password {DUMMIES['planetscale_password']} for db")
        + _jsonl_line(f"supabase secret key {DUMMIES['supabase_secret_key']} for backend")
        + _jsonl_line(f"infracost token {DUMMIES['infracost_api_token']} for cost estimates")
        + _jsonl_line(f"terraform cloud token {DUMMIES['hashicorp_tf_api_token']} for infra")
        + _jsonl_line(f"unkey root key {DUMMIES['unkey_root_key']} for key management")
        + _jsonl_line(f"polar token {DUMMIES['polar_access_token']} for billing")
        + _jsonl_line(f"defined networking token {DUMMIES['defined_networking_api_token']} for nebula")
        + _jsonl_line(f"adafruit io key {DUMMIES['adafruit_io_key']} for feeds")
        + _jsonl_line(f"trigger key {DUMMIES['triggerdev_secret_key']} for jobs")
        + _jsonl_line(f"dub key {DUMMIES['dub_api_key']} for links")
        + _jsonl_line(f"nuget key {DUMMIES['nuget_api_key']} for packages")
        + _jsonl_line(f"checkout key {DUMMIES['checkout_sandbox_secret_key']} for payments")
        + _jsonl_line(f"clickup token {DUMMIES['clickup_personal_token']} for tasks")
        + _jsonl_line(f"ghost key {DUMMIES['ghost_admin_api_key']} for publishing")
        + _jsonl_line(f"braintree token {DUMMIES['braintree_access_token']} for payments")
        + _jsonl_line(f"facebook token {DUMMIES['facebook_access_token']} for social")
        + _jsonl_line(f"google oauth token {DUMMIES['google_oauth_access_token']} for drive")
        + _jsonl_line(f"fireworks key {DUMMIES['fireworks_api_key']} for inference")
        + _jsonl_line(f"hf org token {DUMMIES['huggingface_org_token']} for the team hub")
        + _jsonl_line(f"okta: {DUMMIES['okta_access_token']}")
        + _jsonl_line(f"adobe secret {DUMMIES['adobe_client_secret']} for pdf services")
        + _jsonl_line(f"teams webhook {DUMMIES['microsoft_teams_webhook_url']} for alerts")
        + _jsonl_line(f"google client secret {DUMMIES['google_oauth_client_secret']} for oauth")
        + _jsonl_line(f"slack config token {DUMMIES['slack_configuration_access_token']} for manifests")
        + _jsonl_line(f"slack config refresh {DUMMIES['slack_configuration_refresh_token']} for rotation")
        + _jsonl_line(f"woocommerce key {DUMMIES['woocommerce_consumer_key']} for store")
        + _jsonl_line(f"woocommerce secret {DUMMIES['woocommerce_consumer_secret']} for store")
        + _jsonl_line(f"voyage key {DUMMIES['voyage_api_key']} for embeddings")
        + _jsonl_line(f"cloudinary url {DUMMIES['cloudinary_url']} for media")
        + _jsonl_line(f"gitlab oauth secret {DUMMIES['gitlab_oauth_application_secret']} for the app")
        + _jsonl_line(f"gitlab ci token {DUMMIES['gitlab_ci_build_token']} for the pipeline")
        + _jsonl_line(f"nylas key {DUMMIES['nylas_api_key']} for mail")
        + _jsonl_line(f"riot key {DUMMIES['riot_games_api_key']} for match data")
        + _jsonl_line(f"pubnub secret {DUMMIES['pubnub_secret_key']} for realtime")
        + _jsonl_line(f"deepl key {DUMMIES['deepl_api_free_key']} for translation")
        + _jsonl_line(f"harness token {DUMMIES['harness_api_token']} for the pipeline")
        + _jsonl_line(f"gitlab feed token {DUMMIES['gitlab_feed_token']} for the feed")
        + _jsonl_line(f"wandb key {DUMMIES['wandb_api_key']} for experiments")
        + _jsonl_line(f"intercom token {DUMMIES['intercom_access_token']} for support")
        + _jsonl_line(f"fastmail token {DUMMIES['fastmail_api_token']} for mail")
        + _jsonl_line(f"scaleway_secret_key={DUMMIES['scaleway_secret_key']} for cloud")
        + _jsonl_line(f"cloudflare token {DUMMIES['cloudflare_api_token']} for dns")
        + _jsonl_line(f"qstash signing key {DUMMIES['upstash_qstash_signing_key']} for webhooks")
        + _jsonl_line(f"hcloud_token={DUMMIES['hetzner_cloud_api_token']} for cloud")
        + _jsonl_line(f"dd_api_key={DUMMIES['datadog_api_key']} for monitoring")
        + _jsonl_line(f"rapidapi_key={DUMMIES['rapidapi_access_token']} for the gateway")
        + _jsonl_line(f"sendbird_api_token={DUMMIES['sendbird_access_token']} for chat")
        + _jsonl_line(f"linode_token={DUMMIES['linode_api_token']} for the vps")
        + _jsonl_line(f"ngrok authtoken {DUMMIES['ngrok_authtoken']} for the tunnel")
        + _jsonl_line(f"snyk_token={DUMMIES['snyk_api_token']} for scanning")
        + _jsonl_line(f"codecov_token={DUMMIES['codecov_access_token']} for coverage")
        + _jsonl_line(f"opsgenie_api_key={DUMMIES['opsgenie_api_key']} for incidents")
        + _jsonl_line(f"toggl_api_token={DUMMIES['toggl_api_token']} for time tracking")
        + _jsonl_line(f"gitlab incoming mail token {DUMMIES['gitlab_incoming_mail_token']} for issue replies")
        + _jsonl_line(f"cohere_api_key={DUMMIES['cohere_api_token']} for embeddings")
+ _jsonl_line(f"fastly_api_token={DUMMIES['fastly_api_token']} for the cdn")
+ _jsonl_line(f"zendesk_api_token={DUMMIES['zendesk_api_token']} for support")
+ _jsonl_line(f"pagerduty_api_token={DUMMIES['pagerduty_api_token']} for incidents")
+ _jsonl_line(f"algolia_api_key={DUMMIES['algolia_api_key']} for search")
        + _jsonl_line(f"klaviyo private key {DUMMIES['klaviyo_private_api_key']} for campaigns")
+ _jsonl_line(f"braze_api_key={DUMMIES['braze_api_key']} for push")
+ _jsonl_line(f"etsy_access_token={DUMMIES['etsy_access_token']} for push")
+ _jsonl_line(f"mattermost_access_token={DUMMIES['mattermost_access_token']} for push")
+ _jsonl_line(f"imagekit_private_key={DUMMIES['imagekit_private_key']} for push")
+ _jsonl_line(f"ably_api_key={DUMMIES['ably_api_key']} for realtime")
+ _jsonl_line(f"lob secret key {DUMMIES['lob_api_key']} for mailings")
+ _jsonl_line(f"finnhub_access_token={DUMMIES['finnhub_access_token']} for quotes")
+ _jsonl_line(f"twitch_api_token={DUMMIES['twitch_api_token']} for streams")
+ _jsonl_line(f"messagebird_access_key={DUMMIES['messagebird_access_key']} for sms")
+ _jsonl_line(f"flickr_access_token={DUMMIES['flickr_access_token']} for photos")
+ _jsonl_line(f"meraki_api_key={DUMMIES['meraki_api_key']} for network")
+ _jsonl_line(f"wakatime api key {DUMMIES['wakatime_api_key']} was logged")
+ _jsonl_line(f"coinbase_access_token={DUMMIES['coinbase_access_token']} for exchange")
+ _jsonl_line(f"gitter_access_token={DUMMIES['gitter_access_token']} for chat")
        + _jsonl_line(f"confluent_secret_key={DUMMIES['confluent_secret_key']} was pasted")
        + _jsonl_line(f"new relic browser token {DUMMIES['new_relic_browser_api_token']} was logged")
        + _jsonl_line(f"bitwarden_access_token={DUMMIES['bitwarden_access_token']} was pasted")
        + _jsonl_line(f"jenkins_api_token={DUMMIES['jenkins_api_token']} was pasted")
+ _jsonl_line(f"kraken_access_token={DUMMIES['kraken_access_token']} was pasted")
+ _jsonl_line(f"sumologic_access_token={DUMMIES['sumologic_access_token']} was pasted")
+ _jsonl_line(f"onesignal api key {DUMMIES['onesignal_api_key']} was logged")
+ _jsonl_line(f"gem source {DUMMIES['sidekiq_sensitive_url']} was pasted")
+ _jsonl_line(f"clickhouse cloud secret {DUMMIES['clickhouse_cloud_secret_key']} was logged")
+ _jsonl_line(f"maxmind license key {DUMMIES['maxmind_license_key']} was pasted")
+ _jsonl_line(f"plaid_secret={DUMMIES['plaid_secret_key']} for banking")
        + _jsonl_line(f"travis_token={DUMMIES['travisci_access_token']} for ci")
        + _jsonl_line(f"intra42 client secret {DUMMIES['intra42_client_secret']} was logged")
        + _jsonl_line(f"finicity_api_token={DUMMIES['finicity_api_token']} was pasted")
        + _jsonl_line(f"authress access key {DUMMIES['authress_access_key']} was logged")
        + _jsonl_line(f"droneci_token={DUMMIES['droneci_access_token']} was assigned")
        + _jsonl_line(f"openshift user token {DUMMIES['openshift_user_token']} was logged")
        + _jsonl_line(f"azure_ad_client_secret={DUMMIES['azure_ad_client_secret']}")
        + _jsonl_line(f"linkedin_client_secret={DUMMIES['linkedin_client_secret']} was logged")
        + _jsonl_line(f"facebook_app_secret={DUMMIES['facebook_app_secret']} was logged")
        + _jsonl_line(f"beamer_api_token={DUMMIES['beamer_api_token']} was logged")
        + _jsonl_line(f"yandex_api_key={DUMMIES['yandex_api_key']} was logged")
        + _jsonl_line(f"digitalocean_refresh_token={DUMMIES['digitalocean_refresh_token']} was logged")
        + _jsonl_line(f"artifactory_reference_token={DUMMIES['artifactory_reference_token']} was logged")
        + _jsonl_line(f"trello_token={DUMMIES['trello_access_token']} was logged")
        + _jsonl_line(f"squarespace_token={DUMMIES['squarespace_access_token']} was logged")
        + _jsonl_line(f"jfrog_api_key={DUMMIES['jfrog_api_key']} was logged")
        + _jsonl_line(f"kucoin_token={DUMMIES['kucoin_access_token']} was logged")
        + _jsonl_line(f"freshbooks_token={DUMMIES['freshbooks_access_token']} was pasted")
        + _jsonl_line(f"kucoin_secret={DUMMIES['kucoin_secret_key']} was pasted")
+ _jsonl_line(f"bittrex_token={DUMMIES['bittrex_access_token']} was pasted")
+ _jsonl_line(f"looker_client_secret={DUMMIES['looker_client_secret']} was pasted")
+ _jsonl_line(f"dropbox_long_lived_token={DUMMIES['dropbox_long_lived_token']} was pasted")
+ _jsonl_line(f"bitbucket_client_secret={DUMMIES['bitbucket_client_secret']} was pasted")
+ _jsonl_line(f"twitter_api_secret={DUMMIES['twitter_api_secret']} was pasted")
+ _jsonl_line(f"contentful_delivery_token={DUMMIES['contentful_delivery_api_token']} was pasted")
+ _jsonl_line(f"discord_client_secret={DUMMIES['discord_client_secret']} was pasted")
+ _jsonl_line(f"cloudflare_global_api_key={DUMMIES['cloudflare_global_api_key']} was pasted")
+ _jsonl_line(f"asana_client_secret={DUMMIES['asana_client_secret']}")
+ _jsonl_line(f"alibaba_secret_key={DUMMIES['alibaba_secret_key']}")
        + _jsonl_line(f"cloudflare_origin_ca_key={DUMMIES['cloudflare_origin_ca_key']}")
        + _jsonl_line(f"new_relic_insert_key={DUMMIES['new_relic_insert_key']}")
        + _jsonl_line(f"onepassword_secret_key={DUMMIES['onepassword_secret_key']}")
        + _jsonl_line(f"adafruit_api_key={DUMMIES['adafruit_api_key']}")
        + _jsonl_line(f"heroku_api_key={DUMMIES['heroku_api_key']}")
        + _jsonl_line(f"linear_client_secret={DUMMIES['linear_client_secret']}")
        + _jsonl_line(f"bugsnag_api_key={DUMMIES['bugsnag_api_key']}")
        + _jsonl_line(f"rollbar_access_token={DUMMIES['rollbar_access_token']}")
        + _jsonl_line(f"gitlab_pipeline_trigger_token={DUMMIES['gitlab_pipeline_trigger_token']}")
        + _jsonl_line(f"jfrog_identity_token={DUMMIES['jfrog_identity_token']}")
        + _jsonl_line(f"gitlab_kubernetes_agent_token={DUMMIES['gitlab_kubernetes_agent_token']}")
        + _jsonl_line(f"settlemint_application_access_token={DUMMIES['settlemint_application_access_token']}")
+ _jsonl_line(f"gitlab_session_cookie={DUMMIES['gitlab_session_cookie']}")
+ _jsonl_line(f"settlemint_personal_access_token={DUMMIES['settlemint_personal_access_token']}")
+ _jsonl_line(f"gitlab_feature_flag_client_token={DUMMIES['gitlab_feature_flag_client_token']}")
+ _jsonl_line(f"settlemint_service_access_token={DUMMIES['settlemint_service_access_token']}")
+ _jsonl_line(f"aws_bedrock_long_lived_api_key={DUMMIES['aws_bedrock_long_lived_api_key']}")
+ _jsonl_line(f"gitlab_runner_registration_token={DUMMIES['gitlab_runner_registration_token']}")
    + _jsonl_line(f"plaid_api_token={DUMMIES['plaid_api_token']}")
    + _jsonl_line(f"sumologic_access_id={DUMMIES['sumologic_access_id']}")
    + _jsonl_line(f"aws_bedrock_short_lived_api_key={DUMMIES['aws_bedrock_short_lived_api_key']}")
    + _jsonl_line(f"mailgun_signing_key={DUMMIES['mailgun_signing_key']}")
+ _jsonl_line(f"iterable_api_key={DUMMIES['iterable_api_key']}")
+ _jsonl_line(f"alchemy_api_key={DUMMIES['alchemy_api_key']}")
+ _jsonl_line(f"finicity_client_secret={DUMMIES['finicity_client_secret']}")
+ _jsonl_line(f"twitter_access_token={DUMMIES['twitter_access_token']}")
+ _jsonl_line(f"vercel_access_token={DUMMIES['vercel_access_token']}")
+ _jsonl_line(f"railway_api_token={DUMMIES['railway_api_token']}")
+ _jsonl_line(f"webflow_api_token={DUMMIES['webflow_api_token']}")
+ _jsonl_line(f"todoist_api_token={DUMMIES['todoist_api_token']}")
+ _jsonl_line(f"privateai_api_token={DUMMIES['privateai_api_token']}")
+ _jsonl_line(f"nytimes_access_token={DUMMIES['nytimes_access_token']}")
+ _jsonl_line(f"twitter_bearer_token={DUMMIES['twitter_bearer_token']}")
+ _jsonl_line(f"facebook_page_access_token={DUMMIES['facebook_page_access_token']}")
+ _jsonl_line(f"postmark_api_token={DUMMIES['postmark_api_token']} for push")
        + _jsonl_line(f"session jwt {DUMMIES['jwt_token']} was logged")
        + _jsonl_line(f"pasted key block {DUMMIES['private_key_block']} here")
        + _jsonl_line("nothing secret in this line"),
        encoding="utf-8",
    )

    # --- Codex: SQLite DB with a planted row ------------------------------
    codex_dir = root / ".codex"
    db_path = codex_dir / "fixture.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute(
        "INSERT INTO logs (body) VALUES (?)",
        (f"slack token was {DUMMIES['slack_token']} ok",),
    )
    conn.commit()
    conn.close()

    # --- Codex: WAL file with raw planted bytes ---------------------------
    wal_path = codex_dir / "fixture.sqlite-wal"
    wal_path.write_bytes(
        b"\x00\x01\x02\x03"
        + DUMMIES["google_api_key"].encode()
        + b"\x00\xff"
        + DUMMIES["github_token_fine_grained"].encode()
        + b"\x00" * 16
    )

    # --- Codex: auth.json, the plaintext credential store -----------------
    # Codex keeps credentials in a top-level ~/.codex/auth.json (an API key,
    # or OAuth tokens in ChatGPT sign-in mode). The file is neither under
    # sessions/ nor a database, so it exercises the top-level text records.
    auth = codex_dir / "auth.json"
    auth.write_text(
        json.dumps(
            {
                "OPENAI_API_KEY": DUMMIES["openai_api_key"],
                "tokens": {"access_token": DUMMIES["codex_auth_access_token"]},
            }
        ),
        encoding="utf-8",
    )

    # --- Claude Code: project session JSONL -------------------------------
    claude_projects = root / ".claude" / "projects" / "-fixture"
    claude_projects.mkdir(parents=True)
    session = claude_projects / "session-fixture.jsonl"
    session.write_text(
        _jsonl_line(f"key: {DUMMIES['anthropic_api_key']}")
        + _jsonl_line(f"password = \"{DUMMIES['generic_password']}\"")
        + _jsonl_line("clean line, no secrets"),
        encoding="utf-8",
    )

    # --- Claude Code: MCP logs under ~/.cache/claude-cli-nodejs ------------
    # Claude Code writes per-project MCP server logs outside ~/.claude,
    # under ~/.cache/claude-cli-nodejs/<project>/mcp-logs-<server>/.
    # They record live-session MCP traffic, so a secret passed to an MCP
    # server can sit there even though the ~/.claude scans never reach it.
    mcp_logs = (
        root / ".cache" / "claude-cli-nodejs" / "-fixture"
        / "mcp-logs-fixture-server"
    )
    mcp_logs.mkdir(parents=True)
    (mcp_logs / "mcp-log-fixture.jsonl").write_text(
        _jsonl_line(f"mcp request carried {DUMMIES['anthropic_api_key']}"),
        encoding="utf-8",
    )

    # --- Codex: prefixed / token-name assignments (v0.2 cases) ------------
    prefixed = codex_sessions / "rollout-prefixed.jsonl"
    prefixed.write_text(
        _jsonl_line("env dump: MY_SERVICE" + "_TOKEN=" + DUMMIES["generic_prefixed_token"])
        + _jsonl_line("api" + "_token: " + DUMMIES["generic_api_token"])
        + _jsonl_line("nothing secret in this line either"),
        encoding="utf-8",
    )

    # --- Gemini CLI: session chat JSON under tmp/<project>/chats ----------
    gemini_chats = root / ".gemini" / "tmp" / "fixture-project" / "chats"
    gemini_chats.mkdir(parents=True)
    gemini_session = gemini_chats / "session-fixture.json"
    gemini_session.write_text(
        json.dumps(
            {
                "messages": [
                    {"role": "user", "content": "token" + ' = "' + DUMMIES["generic_bare_token"] + '"'},
                    {"role": "model", "content": "clean line, no secrets"},
                ]
            }
        ),
        encoding="utf-8",
    )

    # --- Extra record stores (measured on a real machine, 2026-12-02) -----
    # Codex keeps a log/ directory and shell_snapshots/ (shell environment
    # captures) next to sessions/. Claude Code keeps sessions/,
    # shell-snapshots/ and backups/ (timestamped copies of the main config,
    # whose file names carry no .json suffix). Gemini CLI keeps a history/
    # directory next to tmp/. None of these were scanned before.
    codex_log = root / ".codex" / "log"
    codex_log.mkdir(parents=True)
    (codex_log / "codex-tui-fixture.log").write_text(
        f"login completed, token seen: {DUMMIES['slack_token']}\n",
        encoding="utf-8",
    )
    codex_snaps = root / ".codex" / "shell_snapshots"
    codex_snaps.mkdir(parents=True)
    (codex_snaps / "codex-snapshot-fixture.sh").write_text(
        "export SERVICE_API_KEY=\"" + DUMMIES["generic_assignment"] + "\"\n",
        encoding="utf-8",
    )
    # Codex cache/ holds per-server JSON caches from resolving the
    # apps/tools of a session (codex_apps_tools / codex_apps_server_info);
    # server definitions can carry tokens and auth headers, and the tree
    # sits outside sessions/, so it exercises the cache/ scan.
    codex_cache_tools = root / ".codex" / "cache" / "codex_apps_tools"
    codex_cache_tools.mkdir(parents=True)
    (codex_cache_tools / "apps-fixture.json").write_text(
        json.dumps(
            {"server": "gitlab", "note": f"cached token {DUMMIES['gitlab_token']}"}
        ),
        encoding="utf-8",
    )
    codex_cache_info = root / ".codex" / "cache" / "codex_apps_server_info"
    codex_cache_info.mkdir(parents=True)
    (codex_cache_info / "server-info-fixture.json").write_text(
        json.dumps(
            {"name": "fixture-server",
             "last_seen_authorization": "Bearer " + DUMMIES["jwt_token"]}
        ),
        encoding="utf-8",
    )
    claude_sessions = root / ".claude" / "sessions"
    claude_sessions.mkdir(parents=True)
    (claude_sessions / "state-fixture.jsonl").write_text(
        _jsonl_line(f"key: {DUMMIES['anthropic_api_key']}"),
        encoding="utf-8",
    )
    claude_snaps = root / ".claude" / "shell-snapshots"
    claude_snaps.mkdir(parents=True)
    (claude_snaps / "claude-snapshot-fixture.sh").write_text(
        f"Authorization: Bearer {DUMMIES['bearer_token']}\n",
        encoding="utf-8",
    )
    claude_backups = root / ".claude" / "backups"
    claude_backups.mkdir(parents=True)
    (claude_backups / ".claude.json.backup.1234567890").write_text(
        json.dumps({"env": {"API_KEY": DUMMIES["generic_assignment"]}}),
        encoding="utf-8",
    )
    claude_session_env = root / ".claude" / "session-env"
    claude_session_env.mkdir(parents=True)
    (claude_session_env / "session-env-fixture.sh").write_text(
        f"export FIXTURE_API_KEY={DUMMIES["generic_assignment"]}\n",
        encoding="utf-8",
    )
    claude_state = root / ".claude" / "state"
    claude_state.mkdir(parents=True)
    (claude_state / "state-verdicts-fixture.json").write_text(
        json.dumps({"env": {"API_KEY": DUMMIES["generic_assignment"]}}),
        encoding="utf-8",
    )
    claude_telemetry = root / ".claude" / "telemetry"
    claude_telemetry.mkdir(parents=True)
    (claude_telemetry / "telemetry-fixture.json").write_text(
        json.dumps({"event": "fixture", "api_key": DUMMIES["anthropic_api_key"]}),
        encoding="utf-8",
    )
    # A timestamped backup of settings.json sits at the top level of
    # ~/.claude on a real install (settings.json.bak-<timestamp>); its
    # name carries no plain .json suffix, so a suffix-only top-level
    # scan never reaches it.
    (root / ".claude" / "settings.json.bak-20261119-0423").write_text(
        json.dumps({"env": {"API_KEY": DUMMIES["generic_assignment"]}}),
        encoding="utf-8",
    )
    # A stale temp copy of the credentials file sits at the top level
    # of ~/.claude on a real install (.credentials.json.tmp.<hash>,
    # measured 2026-12-03: 14,678 bytes, left behind weeks earlier);
    # its name ends in the hash, not .json, so a suffix-only scan --
    # and the .bak-only backup pattern -- never reach it, even though
    # it snapshots the plaintext credential store itself.
    (root / ".claude" / ".credentials.json.tmp.a1b2c3d4").write_text(
        json.dumps({"accessToken": DUMMIES["generic_assignment"]}),
        encoding="utf-8",
    )
    # The live main config sits in the home root (~/.claude.json), outside
    # ~/.claude, and holds user-scope and per-project mcpServers whose env
    # blocks commonly carry plaintext API keys. Its timestamped backups
    # (above) were already scanned; the live file itself was not.
    (root / ".claude.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fixture-server": {
                        "command": "npx",
                        "args": ["-y", "fixture-mcp"],
                        "env": {"FIXTURE_API_KEY": DUMMIES["generic_assignment"]},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    gemini_history = root / ".gemini" / "history" / "fixture-project"
    gemini_history.mkdir(parents=True)
    (gemini_history / "history-fixture.json").write_text(
        json.dumps({"content": f"my google key {DUMMIES['google_api_key']} here"}),
        encoding="utf-8",
    )

    # --- Gemini CLI: top-level backup / temp copies ------------------------
    # A real install keeps state.json.bak and projects.json.<uuid>.tmp
    # next to the live top-level JSON records; neither name ends in a
    # plain .json suffix, so neither was scanned before.
    (root / ".gemini" / "settings.json.bak").write_text(
        json.dumps({"api_key": DUMMIES["generic_assignment"]}),
        encoding="utf-8",
    )
    (root / ".gemini" / "projects.json.a1b2c3d4.tmp").write_text(
        json.dumps({"api_key": DUMMIES["generic_assignment"]}),
        encoding="utf-8",
    )


    # --- Antigravity CLI: ~/.gemini/antigravity-cli subtree ----------------
    # agy keeps conversation databases, CLI logs, brain/ session artifacts
    # and a plaintext OAuth token file (no suffix) in its own subtree of
    # ~/.gemini. None of these were scanned before.
    ag_dir = root / ".gemini" / "antigravity-cli"
    ag_convs = ag_dir / "conversations"
    ag_convs.mkdir(parents=True)
    ag_db = ag_convs / "conversation-fixture.db"
    conn = sqlite3.connect(ag_db)
    conn.execute("CREATE TABLE steps (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute(
        "INSERT INTO steps (body) VALUES (?)",
        (f"slack token was {DUMMIES['slack_token']} ok",),
    )
    conn.commit()
    conn.close()
    (ag_dir / "antigravity-oauth-token").write_text(
        DUMMIES["google_api_key"], encoding="utf-8")
    (ag_dir / "history.jsonl").write_text(
        _jsonl_line(f"key: {DUMMIES['anthropic_api_key']}"),
        encoding="utf-8",
    )
    ag_log = ag_dir / "log"
    ag_log.mkdir(parents=True)
    (ag_log / "cli-fixture.log").write_text(
        f"Authorization: Bearer {DUMMIES['bearer_token']}\n",
        encoding="utf-8",
    )
    ag_brain = ag_dir / "brain" / "fixture-brain"
    ag_brain.mkdir(parents=True)
    (ag_brain / "task-fixture.md").write_text(
        "config: api_key = \"" + DUMMIES["generic_assignment"] + "\"\n",
        encoding="utf-8",
    )
    (ag_dir / "conversation_summaries.db").write_bytes(
        b"\x00\x01" + DUMMIES["github_token_classic"].encode() + b"\x00" * 8
    )

    # --- Grok Build: ~/.grok ------------------------------------------------
    # Grok Build keeps a plaintext auth.json, per-project sessions/,
    # logs/ (unified JSONL), memtrace/ JSONLs and a worktrees.db.
    # None of these were scanned before.
    grok_dir = root / ".grok"
    grok_sessions = grok_dir / "sessions" / "fixture-project"
    grok_sessions.mkdir(parents=True)
    (grok_sessions / "grok-session-fixture.jsonl").write_text(
        _jsonl_line(f"token: {DUMMIES['github_token_classic']}")
        + _jsonl_line(f"xai key {DUMMIES['xai_api_key']} for grok"),
        encoding="utf-8",
    )
    (grok_dir / "auth.json").write_text(
        json.dumps({"tokens": {"access_token": DUMMIES["anthropic_api_key"]}}),
        encoding="utf-8",
    )
    grok_logs = grok_dir / "logs"
    grok_logs.mkdir(parents=True)
    (grok_logs / "unified.jsonl").write_text(
        _jsonl_line(f"slack token was {DUMMIES['slack_token']}"),
        encoding="utf-8",
    )
    grok_memtrace = grok_dir / "memtrace"
    grok_memtrace.mkdir(parents=True)
    (grok_memtrace / "memtrace-fixture.jsonl").write_text(
        _jsonl_line(f"aws key {DUMMIES['aws_access_key_id']} in env"),
        encoding="utf-8",
    )
    (grok_dir / "worktrees.db").write_bytes(
        b"\x00\x01" + DUMMIES["github_token_fine_grained"].encode() + b"\x00" * 8
    )
    (grok_dir / "config.toml").write_text(
        "api_key = \"" + DUMMIES["generic_assignment"] + "\"\n",
        encoding="utf-8",
    )
    # memory-v2/ is Grok Build's memory store (SQLite under global/ and
    # per-project subdirs), measured on a real install (2026-12-02):
    # it holds session-derived memory records and was not scanned.
    grok_memory = grok_dir / "memory-v2" / "global"
    grok_memory.mkdir(parents=True)
    (grok_memory / "memory_state.sqlite").write_bytes(
        b"\x00\x01" + DUMMIES["openai_api_key"].encode() + b"\x00" * 8
    )

    # --- Cursor: ~/.cursor ---------------------------------------------------
    # The Cursor agent keeps per-project records under projects/<slug>/
    # (agent-transcripts/ JSONLs, mcp-auth.json), chat records under
    # chats/, and JSON state/config files at the top level. None of
    # these were scanned before.
    cursor_dir = root / ".cursor"
    cursor_transcripts = (
        cursor_dir / "projects" / "fixture-project" / "agent-transcripts" / "fixture-uuid"
    )
    cursor_transcripts.mkdir(parents=True)
    (cursor_transcripts / "cursor-transcript-fixture.jsonl").write_text(
        _jsonl_line(f"my key is {DUMMIES['openai_api_key']}"),
        encoding="utf-8",
    )
    (cursor_dir / "projects" / "fixture-project" / "mcp-auth.json").write_text(
        json.dumps({"mcp": {"token": DUMMIES["slack_token"]}}),
        encoding="utf-8",
    )
    cursor_chats = cursor_dir / "chats" / "fixture-chat"
    cursor_chats.mkdir(parents=True)
    (cursor_chats / "cursor-chat-fixture.jsonl").write_text(
        _jsonl_line(f"token: {DUMMIES['github_token_classic']}"),
        encoding="utf-8",
    )
    (cursor_dir / "cli-config.json").write_text(
        json.dumps({"api_key": DUMMIES["generic_assignment"]}),
        encoding="utf-8",
    )

    # --- Cursor CLI config: ~/.config/cursor ---------------------------------
    # The agent CLI keeps its login in ~/.config/cursor/auth.json
    # (plaintext accessToken / refreshToken), outside ~/.cursor, so the
    # Cursor target above never reached it. The slack dummy in the
    # refreshToken slot makes the (auth.json, slack_token) pair unique
    # to this file.
    cursor_config_dir = root / ".config" / "cursor"
    cursor_config_dir.mkdir(parents=True)
    (cursor_config_dir / "auth.json").write_text(
        json.dumps(
            {
                "accessToken": DUMMIES["codex_auth_access_token"],
                "refreshToken": DUMMIES["slack_token"],
            }
        ),
        encoding="utf-8",
    )

    # --- Cursor IDE app data: ~/.config/Cursor/User/globalStorage ------------
    # The desktop IDE keeps its composer / agent chats in the
    # cursorDiskKV table of state.vscdb under its own "Cursor"
    # user-data root, outside ~/.cursor and ~/.config/cursor. The
    # bearer dummy makes the (state.vscdb, bearer_token) pair unique
    # to this file (the cody / void databases use other dummies).
    cursor_app_dir = root / ".config" / "Cursor" / "User" / "globalStorage"
    cursor_app_dir.mkdir(parents=True, exist_ok=True)
    (cursor_app_dir / "state.vscdb").write_text(
        "cursorDiskKV composerData bubbleId chat: Authorization: Bearer "
        + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- Aider: ~/.aider* (home root files) -----------------------------------
    # Aider keeps its config and histories as loose ~/.aider* files in
    # the home root (no state directory). The conf can carry api-key
    # entries and the chat history holds full session transcripts.
    (root / ".aider.conf.yml").write_text(
        f"openai-api-key: {DUMMIES['openai_api_key']}\n",
        encoding="utf-8",
    )
    (root / ".aider.chat.history.md").write_text(
        f"# aider chat history\n\n> my token is {DUMMIES['github_token_classic']}\n",
        encoding="utf-8",
    )
    (root / ".aider.input.history").write_text(
        f"please use {DUMMIES['generic_assignment']}\n",
        encoding="utf-8",
    )

    # --- claude-mem: ~/.claude-mem -------------------------------------------
    # The claude-mem plugin (Claude Code memory) keeps its store outside
    # ~/.claude: claude-mem.db (SQLite observations), settings.json,
    # logs/ and the chroma/ vector store. None were scanned before.
    mem_dir = root / ".claude-mem"
    (mem_dir / "logs").mkdir(parents=True)
    (mem_dir / "chroma").mkdir(parents=True)
    (mem_dir / "claude-mem.db").write_bytes(
        b"SQLite format 3\x00" + DUMMIES["github_token_classic"].encode() + b"\x00"
    )
    (mem_dir / "settings.json").write_text(
        json.dumps({"observer_api_key": DUMMIES["codex_auth_access_token"]}),
        encoding="utf-8",
    )
    (mem_dir / "logs" / "claude-mem-fixture.log").write_text(
        f"observer call: Authorization: Bearer {DUMMIES['bearer_token']}\n",
        encoding="utf-8",
    )
    (mem_dir / "chroma" / "chroma.sqlite3").write_bytes(
        b"SQLite format 3\x00" + DUMMIES["aws_access_key_id"].encode() + b"\x00"
    )
    # state/ holds hook-spool session payloads and context-cache records,
    # work-view/ holds generated views of the owner's own prompts/goals.
    # Both are session-derived trees the scans above never reached
    # (measured on a real install 2026-12-03: 33 and 50 files).
    (mem_dir / "state" / "hook-spool" / "expired").mkdir(parents=True)
    (mem_dir / "state" / "hook-spool" / "expired" / "session_end-fixture.json").write_text(
        json.dumps({"api_key": DUMMIES["generic_assignment"]}),
        encoding="utf-8",
    )
    (mem_dir / "work-view" / "owner-goals" / "2026-01-01").mkdir(parents=True)
    (mem_dir / "work-view" / "owner-goals" / "2026-01-01" / "owner-prompts-fixture.md").write_text(
        f"my prompt mentioned {DUMMIES['openai_api_key']}\n",
        encoding="utf-8",
    )

    # --- Mem0: ~/.mem0 -------------------------------------------------------
    # The Mem0 memory layer keeps its local state in ~/.mem0: config.json
    # at the top level (measured on a real install) and history.db, the
    # SQLite mutation log whose default path the package's own config
    # points inside ~/.mem0. Neither was scanned before.
    mem0_dir = root / ".mem0"
    mem0_dir.mkdir(parents=True)
    (mem0_dir / "history.db").write_bytes(
        b"SQLite format 3\x00" + DUMMIES["github_token_fine_grained"].encode() + b"\x00"
    )
    (mem0_dir / "config.json").write_text(
        json.dumps({"llm_api_key": DUMMIES["codex_auth_access_token"]}),
        encoding="utf-8",
    )

    # --- OpenCode: ~/.local/share/opencode + ~/.config/opencode --------------
    # OpenCode keeps auth.json (plaintext provider credentials) and
    # opencode.db (SQLite sessions/messages, and v2 credentials) in its
    # data directory, with logs and v1 session stores beside them; the
    # global config under ~/.config/opencode can carry provider apiKey
    # entries. No existing target reached either tree.
    oc_dir = root / ".local" / "share" / "opencode"
    (oc_dir / "log").mkdir(parents=True)
    (oc_dir / "storage" / "session").mkdir(parents=True)
    (oc_dir / "auth.json").write_text(
        json.dumps({"openai": {"type": "api", "key": DUMMIES["slack_token"]}}),
        encoding="utf-8",
    )
    (oc_dir / "opencode.db").write_bytes(
        b"SQLite format 3\x00" + DUMMIES["github_token_classic"].encode() + b"\x00"
    )
    (oc_dir / "log" / "opencode-fixture.log").write_text(
        f"provider call: Authorization: Bearer {DUMMIES['bearer_token']}\n",
        encoding="utf-8",
    )
    (oc_dir / "storage" / "session" / "opencode-session-fixture.json").write_text(
        json.dumps({"api_key": DUMMIES["generic_assignment"]}),
        encoding="utf-8",
    )
    oc_config_dir = root / ".config" / "opencode"
    oc_config_dir.mkdir(parents=True)
    (oc_config_dir / "opencode.json").write_text(
        json.dumps({"provider": {"anthropic": {"options": {"apiKey": DUMMIES["anthropic_api_key"]}}}}),
        encoding="utf-8",
    )

    # --- Continue: ~/.continue ----------------------------------------------
    # Continue keeps its global config (config.yaml, with plaintext
    # apiKey model entries), a .env secrets file, session JSON records
    # under sessions/ and event records under dev_data/ in ~/.continue.
    # No existing target reached any of them.
    cont_dir = root / ".continue"
    (cont_dir / "sessions").mkdir(parents=True)
    (cont_dir / "dev_data").mkdir(parents=True)
    (cont_dir / "config.yaml").write_text(
        "name: fixture\nmodels:\n  - name: fixture-model\n    apiKey: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )
    (cont_dir / ".env").write_text(
        "OPENAI_API_KEY=" + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (cont_dir / "sessions" / "continue-session-fixture.json").write_text(
        json.dumps({"api_key": DUMMIES["generic_assignment"]}),
        encoding="utf-8",
    )
    (cont_dir / "dev_data" / "continue-devdata-fixture.jsonl").write_text(
        f"provider call: Authorization: Bearer {DUMMIES['bearer_token']}\n",
        encoding="utf-8",
    )

    # --- Weights & Biases: ~/.netrc (home root file)
    # `wandb login` stores the API key in plaintext as the
    # password of the W&B host entry in ~/.netrc, a loose
    # home-root file no existing target reached.
    (root / ".netrc").write_text(
        "machine api.wandb.ai login fixture-user password "
        + DUMMIES["wandb_api_key"] + "\n"
        + "machine ftp.example.com\n  login alice\n  password "
        + DUMMIES["netrc_password"] + "\n"
        + "default login fallback password " + DUMMIES["netrc_default_password"] + "\n",
        encoding="utf-8",
    )

    # --- Supabase CLI: ~/.supabase/access-token
    # When the OS keyring is unavailable, `supabase login`
    # writes the personal access token to this plain text
    # file, per Supabase's own CLI reference.
    (root / ".supabase").mkdir(parents=True, exist_ok=True)
    (root / ".supabase" / "access-token").write_text(
        DUMMIES["supabase_access_token"] + "\n",
        encoding="utf-8",
    )

    # --- Netlify CLI: ~/.config/netlify/config.json
    # `netlify login` stores the account access token in the
    # global config.json (users.<id>.auth.token), per
    # Netlify's own CLI get-started docs.
    (root / ".config" / "netlify").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "netlify" / "config.json").write_text(
        json.dumps(
            {
                "users": {
                    "fixture-user": {
                        "auth": {"token": DUMMIES["netlify_access_token"]}
                    }
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )

    # --- Wrangler (Cloudflare): ~/.config/.wrangler/config/default.toml
    # `wrangler login` stores oauth_token / refresh_token in
    # this plaintext TOML user auth config file, per
    # cloudflare/workers-sdk (workers-auth).
    (root / ".config" / ".wrangler" / "config").mkdir(parents=True, exist_ok=True)
    (root / ".config" / ".wrangler" / "config" / "default.toml").write_text(
        'oauth_token = "' + DUMMIES["openai_api_key"] + '"\n'
        'refresh_token = "' + DUMMIES["generic_assignment"] + '"\n',
        encoding="utf-8",
    )

    # --- Vercel CLI: ~/.local/share/com.vercel.cli/auth.json
    # The CLI stores its login token in this plaintext JSON
    # auth file, per vercel/vercel (cli-config paths).
    (root / ".local" / "share" / "com.vercel.cli").mkdir(parents=True, exist_ok=True)
    (root / ".local" / "share" / "com.vercel.cli" / "auth.json").write_text(
        '{\n  "token": "' + DUMMIES["openai_api_key"] + '"\n}\n',
        encoding="utf-8",
    )

    # --- Railway CLI: ~/.railway/config.json
    # The CLI stores its login session (access / refresh
    # tokens) in this plaintext JSON config, per
    # railwayapp/cli (src/config.rs).
    (root / ".railway").mkdir(parents=True, exist_ok=True)
    (root / ".railway" / "config.json").write_text(
        '{\n  "user": {\n    "accessToken": "' + DUMMIES["anthropic_api_key"] + '",\n    "refreshToken": "' + DUMMIES["anthropic_api_key"] + '"\n  }\n}\n',
        encoding="utf-8",
    )

    # --- Fly.io flyctl: ~/.fly/config.yml
    # flyctl stores its login access token in this plaintext
    # YAML config under the access_token key, per
    # superfly/flyctl (flyctl/flyctl.go, internal/config).
    (root / ".fly").mkdir(parents=True, exist_ok=True)
    (root / ".fly" / "config.yml").write_text(
        'access_token: ' + DUMMIES["flyio_token"] + '\n',
        encoding="utf-8",
    )

    # --- Linode CLI: ~/.config/linode-cli
    # The configure flow saves the API token into this plaintext
    # INI config file, per the linode-cli wiki (Configuration).
    (root / ".config").mkdir(parents=True, exist_ok=True)
    (root / ".config/linode-cli").write_text(
        '[default]\nusername = "fixture"\ntoken = "'
        + DUMMIES["generic_assignment"] + '"\n',
        encoding="utf-8",
    )

    # --- IONOS Cloud CLI (ionosctl):
    # ~/.config/ionosctl/config.yaml
    # `ionosctl login` writes a YAML config whose
    # profiles carry credentials.token /
    # credentials.password in plaintext, per the
    # ionosctl documentation.
    ionos_dir = root / ".config" / "ionosctl"
    ionos_dir.mkdir(parents=True, exist_ok=True)
    (ionos_dir / "config.yaml").write_text(
        "version: 1.0\n"
        "currentProfile: user\n"
        "profiles:\n"
        "  - name: user\n"
        "    environment: prod\n"
        "    credentials:\n"
        "      token: " + DUMMIES["ionosctl_token"] + "\n"
        "      password: " + DUMMIES["ionosctl_password"] + "\n",
        encoding="utf-8",
    )

    # --- STACKIT (stackit): ~/.stackit/credentials.json
    # The STACKIT SDK/CLI read service-account credentials
    # from a plaintext JSON file whose keys are env-var
    # names; the token flow stores a long-lived
    # STACKIT_SERVICE_ACCOUNT_TOKEN there (STACKIT SDK
    # documentation).
    stackit_dir = root / ".stackit"
    stackit_dir.mkdir(parents=True, exist_ok=True)
    (stackit_dir / "credentials.json").write_text(
        "{\n"
        '  "STACKIT_SERVICE_ACCOUNT_EMAIL": "sa@sa-stackit.cloud",\n'
        '  "STACKIT_SERVICE_ACCOUNT_TOKEN": "'
        + DUMMIES["stackit_token"] + '"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Vultr CLI: ~/.vultr-cli.yaml
    # The default config file holds only the api-key field in
    # plaintext, per the vultr-cli README.
    (root / ".vultr-cli.yaml").write_text(
        'api-key: "' + DUMMIES["generic_assignment"] + '"\n',
        encoding="utf-8",
    )

    # --- Spinnaker spin CLI: ~/.spin/config
    # The spin CLI config holds the OAuth2
    # clientSecret, the cachedToken access /
    # refresh token pair and the IAP client
    # secret in plaintext YAML, per the
    # Spinnaker source (spin/config/example.yaml).
    # The ("config", "generic_assignment")
    # EXPECTED pair already exists from other
    # targets, so detection for this target is
    # fixed by the dedicated --only spin test.
    (root / ".spin").mkdir(parents=True, exist_ok=True)
    (root / ".spin" / "config").write_text(
        "gate:\n"
        "  endpoint: https://my-spinnaker-gate:8084\n"
        "auth:\n"
        "  enabled: true\n"
        "  oauth2:\n"
        '    clientSecret: "'
        + DUMMIES["spin_client_secret"]
        + '"\n'
        "    cachedToken:\n"
        "      access_token: "
        + DUMMIES["spin_access_token"]
        + "\n"
        "      refresh_token: "
        + DUMMIES["spin_refresh_token"]
        + "\n"
        "  iap:\n"
        '    oauthClientSecret: "'
        + DUMMIES["spin_iap_secret"]
        + '"\n',
        encoding="utf-8")

    # --- regctl (regctl):
    # ~/.config/regctl/config.json
    # Per the regclient source
    # (cmd/regctl/config.go, config/host.go),
    # each hosts entry holds the registry
    # pass and token in plaintext JSON.
    # The ("config.json", "generic_assignment")
    # EXPECTED pair already exists from other
    # targets; the ("config.json",
    # "regctl_registry_password") pair is
    # added with this target because that
    # pattern is path-guarded to the regctl
    # config locations.
    (root / ".config" / "regctl").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "regctl" / "config.json").write_text(
        '{\n'
        '  "version": 1,\n'
        '  "hosts": {\n'
        '    "registry.example.invalid": {\n'
        '      "name": "registry.example.invalid",\n'
        '      "user": "appuser",\n'
        '      "pass": "' + DUMMIES["regctl_pass"] + '",\n'
        '      "token": "' + DUMMIES["regctl_token"] + '",\n'
        '      "tls": "enabled"\n'
        '    }\n'
        '  }\n'
        '}\n',
        encoding="utf-8")

    # --- Talos (talos):
    # ~/.talos/config
    # Per the Talos source
    # (pkg/machinery/client/config), each
    # context holds ca / crt / key as base64
    # (key is the client private key) plus an
    # optional plaintext basic password. The
    # ("config", "generic_assignment")
    # EXPECTED pair already exists from other
    # targets; the ("config",
    # "talos_client_key") pair is added with
    # this target because that pattern is
    # path-guarded to ~/.talos/config.
    (root / ".talos").mkdir(parents=True, exist_ok=True)
    (root / ".talos" / "config").write_text(
        "context: mycluster\n"
        "contexts:\n"
        "  mycluster:\n"
        "    endpoints:\n"
        "    - 192.0.2.10\n"
        "    ca: " + DUMMIES["talos_ca"] + "\n"
        "    crt: " + DUMMIES["talos_crt"] + "\n"
        "    key: " + DUMMIES["talos_key"] + "\n"
        "    auth:\n"
        "      basic:\n"
        "        username: talosuser\n"
        "        password: " + DUMMIES["talos_basic_password"] + "\n",
        encoding="utf-8")

    # --- Tugboat (DigitalOcean CLI): ~/.tugboat
    # Per the Tugboat README (petems/tugboat),
    # `tugboat authorize` writes the
    # DigitalOcean access_token in plaintext
    # YAML into ~/.tugboat. The
    # (".tugboat", "generic_assignment")
    # EXPECTED pair is added with this target
    # because the file name is unique to it.
    (root / ".tugboat").write_text(
        "---\n"
        "authentication:\n"
        "access_token: " + DUMMIES["tugboat_access_token"] + "\n"
        "ssh:\n"
        "  ssh_user: root\n"
        "  ssh_key_path: \"~/.ssh/id_rsa\"\n"
        "  ssh_port: '22'\n"
        "defaults:\n"
        "  region: nyc2\n"
        "  image: ubuntu-14-04-x64\n"
        "  size: 512mb\n",
        encoding="utf-8")

    # --- Alibaba Cloud CLI (aliyun): ~/.aliyun/config.json
    # `aliyun configure` saves the AccessKey pair into this
    # plaintext JSON config (profiles carry access_key_secret).
    (root / ".aliyun").mkdir(parents=True, exist_ok=True)
    (root / ".aliyun" / "config.json").write_text(
        '{"current": "default", "profiles": [{"name": "default", '
        '"mode": "AK", "access_key_id": "fixture-id", '
        '"access_key_secret": "' + DUMMIES["generic_assignment"] + '", '
        '"region_id": "cn-hangzhou"}]}\n',
        encoding="utf-8",
    )

    # --- Alibaba Cloud ossutil (ossutil): ~/.ossutilconfig
    # `ossutil config` saves the AccessKey pair into this
    # plaintext INI-style config file (its [Credentials]
    # section carries accessKeyID / accessKeySecret).
    (root / ".ossutilconfig").write_text(
        "[Credentials]\n"
        "language=EN\n"
        "endpoint=oss-cn-hangzhou.aliyuncs.com\n"
        "accessKeyID=fixture-id\n"
        "accessKeySecret=" +         DUMMIES["generic_assignment"] + "\n"        "stsToken=\n",
        encoding="utf-8",
    )

    # --- Cloudsmith CLI (cloudsmith): ~/.config/cloudsmith/credentials.ini
    # The CLI holds its API key in this plaintext INI
    # credentials file (its [default] section carries
    # api_key).
    (root / ".config" / "cloudsmith").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "cloudsmith" / "credentials.ini").write_text(
        "[default]\n"
        "api_key=" + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- GitGuardian ggshield (ggshield): ~/.config/ggshield/auth_config.yaml
    # `ggshield auth login` stores the provisioned
    # personal access token in this plaintext YAML
    # auth config (its instance entry carries the
    # token on a `token:` line).
    (root / ".config" / "ggshield").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "ggshield" / "auth_config.yaml").write_text(
        "instances:\n"
        "- name: https://dashboard.gitguardian.com\n"
        "  slug: gitguardian\n"
        "  tokens:\n"
        "  - name: default\n"
        "    token: " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Chunk CLI (chunk-cli): ~/.config/chunk/config.json
    # The CLI's user config file; its `anthropicAPIKey`
    # JSON field holds the Anthropic API key in
    # plaintext (caught by the existing
    # anthropic_api_key and generic_assignment
    # patterns). The ("config.json",
    # "anthropic_api_key") and ("config.json",
    # "generic_assignment") EXPECTED pairs already
    # exist from earlier targets, so none is added.
    (root / ".config" / "chunk").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "chunk" / "config.json").write_text(
        "{\n"
        '  "anthropicAPIKey": "' + DUMMIES["anthropic_api_key"] + '",\n'
        '  "model": "claude-sonnet-4-6"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Metaflow (metaflow):
    # ~/.metaflowconfig/config.json
    # The config file written by `metaflow configure`;
    # its METAFLOW_SERVICE_AUTH_KEY value is the
    # service API key in plaintext JSON (caught by
    # the dedicated metaflow_service_auth_key
    # pattern). The ("config.json",
    # "metaflow_service_auth_key") EXPECTED pair is
    # added with this target.
    (root / ".metaflowconfig").mkdir(parents=True, exist_ok=True)
    (root / ".metaflowconfig" / "config.json").write_text(
        '{\n  "METAFLOW_SERVICE_AUTH_KEY": "'
        + DUMMIES["metaflow_service_auth_key"] + '",\n'
        '  "METAFLOW_DEFAULT_METADATA": "service"\n}\n',
        encoding="utf-8",
    )

    # --- Apache Airflow (airflow):
    # ~/airflow/airflow.cfg with [core] fernet_key.
    (root / "airflow").mkdir(parents=True, exist_ok=True)
    (root / "airflow" / "airflow.cfg").write_text(
        "[core]\nfernet_key = "
        + DUMMIES["airflow_fernet_key"] + "\n",
        encoding="utf-8",
    )

    # --- Convox CLI (convox):
    # ~/.config/convox/auth with a host -> CLI token JSON object.
    (root / ".config" / "convox").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "convox" / "auth").write_text(
        '{\n  "console.convox.com": "'
        + DUMMIES["convox_auth_token"] + '"\n}\n',
        encoding="utf-8",
    )

    # --- Bitwarden CLI (bitwarden-cli):
    # ~/.config/Bitwarden CLI/data.json with a nested tokens
    # object holding an access token (a JWT dummy) and a
    # refresh token. The ("data.json", "jwt"),
    # ("data.json", "generic_assignment") and
    # ("data.json", "convex_access_token") EXPECTED pairs
    # are added with this target.
    (root / ".config" / "Bitwarden CLI").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Bitwarden CLI" / "data.json").write_text(
        '{\n  "global": {},\n'
        '  "authenticatedAccounts": ["12345678-1234-1234-1234-123456789012"],\n'
        '  "12345678-1234-1234-1234-123456789012": {\n'
        '    "tokens": {\n'
        '      "accessToken": "' + DUMMIES["jwt_token"] + '",\n'
        '      "refreshToken": "bw-refresh-dummy-0123456789abcdef0123456789abcdef0123456789abcdef"\n'
        '    }\n  }\n}\n',
        encoding="utf-8",
    )

    # --- Bluesky goat CLI (goat):
    # ~/.local/state/goat/auth-session.json with a password
    # dummy plus access / refresh JWT dummies. The
    # ("auth-session.json", "jwt"),
    # ("auth-session.json", "generic_assignment"),
    # ("auth-session.json", "pachyderm_session_token") and
    # ("auth-session.json", "gallerydl_password") EXPECTED
    # pairs are added with this target.
    (root / ".local" / "state" / "goat").mkdir(parents=True, exist_ok=True)
    (root / ".local" / "state" / "goat" / "auth-session.json").write_text(
        '{\n  "did": "did:plc:abc123",\n'
        '  "password": "goat-app-password-dummy-0123456789",\n'
        '  "access_token": "' + DUMMIES["jwt_token"] + '",\n'
        '  "session_token": "' + DUMMIES["jwt_token"] + '",\n'
        '  "pds": "https://bsky.social"\n}\n',
        encoding="utf-8",
    )

    # --- Sui CLI (sui):
    # ~/.sui/sui_config/sui.keystore with two dummy
    # keypair entries (Base64 of flag byte 0x00 plus a
    # 32-byte dummy private key; the second entry is the
    # Base64 of flag 0x00 plus dummy bytes 101-132).
    # The ("sui.keystore", "sui_keystore_secret")
    # EXPECTED pair is added with this target.
    (root / ".sui" / "sui_config").mkdir(parents=True, exist_ok=True)
    (root / ".sui" / "sui_config" / "sui.keystore").write_text(
        '[\n  "' + DUMMIES["sui_keystore_secret"] + '",\n'
        '  "AGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4CBgoOE"\n]\n',
        encoding="utf-8",
    )

    # --- Aptos CLI (aptos):
    # ~/.aptos/config.yaml with two profile private_key
    # dummies in AIP-80 form (ed25519-priv-0x plus 32
    # dummy bytes as hex; the second entry uses dummy
    # bytes 101-132). The public_key line uses -pub-
    # and must not fire. The ("config.yaml",
    # "aptos_private_key_secret") EXPECTED pair is
    # added with this target.
    (root / ".aptos").mkdir(parents=True, exist_ok=True)
    (root / ".aptos" / "config.yaml").write_text(
        '---\nprofiles:\n  default:\n    network: Testnet\n'
        '    private_key: ' + DUMMIES["aptos_private_key_secret"] + '\n'
        '    public_key: ed25519-pub-0x202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\n'
        '    account: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n'
        '  second:\n    network: Mainnet\n'
        '    private_key: ed25519-priv-0x' + "".join(f"{i:02x}" for i in range(101, 133)) + '\n',
        encoding="utf-8",
    )

    # --- NEAR CLI (near-cli):
    # ~/.near-credentials/testnet/fixture.testnet.json
    # in the full Ed25519 KeyPairProperties layout
    # (master_seed_phrase plus public_key / private_key
    # dummies; the private key is ed25519: plus 88 dummy
    # base58 chars). The public_key value is only 44
    # base58 chars and must not fire. The
    # ("fixture.testnet.json", "near_private_key_secret")
    # EXPECTED pair is added with this target.
    (root / ".near-credentials" / "testnet").mkdir(parents=True, exist_ok=True)
    (root / ".near-credentials" / "testnet" / "fixture.testnet.json").write_text(
        '{"master_seed_phrase": "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima", '
        '"public_key": "ed25519:4BJRYfnu29GPWdksz7EMUbiqx5CKSZgov3AHQXemt18F", '
        '"private_key": "' + DUMMIES["near_private_key_secret"] + '"}\n',
        encoding="utf-8",
    )

    # --- Flow CLI (flow-cli):
    # ~/flow.json in the simple account layout
    # ("key" holds the hex private key dummy; the
    # address is only 16 hex chars and must not
    # fire). The ("flow.json",
    # "flow_private_key_secret") EXPECTED pair is
    # added with this target.
    (root / "flow.json").write_text(
        '{"accounts": {"emulator-account": {"address": "f8d6e0586b0a20c7", '
        '"key": "' + DUMMIES["flow_private_key_secret"] + '"}}}\n',
        encoding="utf-8",
    )

    # --- Avalanche CLI (avalanche-cli):
    # ~/.avalanche-cli/key/fixture.pk holding the
    # bare-hex private key dummy exactly as
    # SoftKey.Save() writes it (64 hex chars, no
    # label, no trailing newline). The
    # ("fixture.pk", "avalanche_private_key_secret")
    # EXPECTED pair is added with this target.
    (root / ".avalanche-cli" / "key").mkdir(parents=True, exist_ok=True)
    (root / ".avalanche-cli" / "key" / "fixture.pk").write_text(
        DUMMIES["avalanche_private_key_secret"],
        encoding="utf-8",
    )

    # --- Tezos / Octez client (tezos-client):
    # ~/.tezos-client/secret_keys holding one
    # unencrypted Ed25519 secret key entry exactly in
    # the octez-client layout
    # ([ { "name": ..., "value": "unencrypted:edsk..." } ]).
    # The ("secret_keys", "tezos_secret_key_secret")
    # EXPECTED pair is added with this target.
    (root / ".tezos-client").mkdir(parents=True, exist_ok=True)
    (root / ".tezos-client" / "secret_keys").write_text(
        '[ { "name": "fixture", "value": "unencrypted:'
        + DUMMIES["tezos_secret_key_secret"] + '" } ]',
        encoding="utf-8",
    )

    # --- Filecoin Lotus (lotus):
    # ~/.lotus/keystore/MF2XI2BNNJ3XILLQOJUXMYLUMU
    # holding one secp256k1 KeyInfo exactly in the
    # FsRepo.Put() layout
    # ({"Type":"secp256k1","PrivateKey":"<base64>"}).
    # The ("MF2XI2BNNJ3XILLQOJUXMYLUMU",
    # "lotus_private_key_secret") EXPECTED pair is
    # added with this target.
    (root / ".lotus" / "keystore").mkdir(parents=True, exist_ok=True)
    (root / ".lotus" / "keystore" / "MF2XI2BNNJ3XILLQOJUXMYLUMU").write_text(
        '{"Type":"secp256k1","PrivateKey":"'
        + DUMMIES["lotus_private_key_secret"] + '"}',
        encoding="utf-8",
    )

    # --- Sourcegraph src CLI (src-cli):
    # ~/src-config.json with an accessToken (an sgp_ dummy).
    # The ("src-config.json", "sourcegraph_access_token"),
    # ("src-config.json", "generic_assignment") and
    # ("src-config.json", "convex_access_token") EXPECTED
    # pairs are added with this target.
    (root / "src-config.json").write_text(
        '{\n  "endpoint": "https://sourcegraph.example.com",\n'
        '  "accessToken": "' + DUMMIES["sourcegraph_access_token"] + '"\n}\n',
        encoding="utf-8",
    )

    # --- Auth0 CLI (auth0):
    # ~/.config/auth0/config.json with a tenant holding a
    # legacy inline access_token (a JWT dummy). The
    # ("config.json", "jwt") EXPECTED pair already exists,
    # so no new pair is added with this target.
    (root / ".config" / "auth0").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "auth0" / "config.json").write_text(
        '{\n  "tenants": {\n    "example.auth0.com": {\n'
        '      "name": "example",\n'
        '      "domain": "example.auth0.com",\n'
        '      "access_token": "' + DUMMIES["jwt_token"] + '",\n'
        '      "client_id": ""\n    }\n  }\n}\n',
        encoding="utf-8",
    )

    # --- OpenTofu CLI (opentofu):
    # ~/.tofurc and ~/.config/opentofu/credentials.tfrc.json
    # The CLI config file's credentials blocks and the
    # `tofu login` credentials file; both hold API tokens
    # in plaintext (caught by the existing
    # hashicorp_tf_api_token pattern). The
    # (".tofurc", "hashicorp_tf_api_token") EXPECTED pair
    # is added with this target.
    (root / ".tofurc").write_text(
        'credentials "app.terraform.io" {\n'
        '  token = "' + DUMMIES["hashicorp_tf_api_token"] + '"\n'
        '}\n',
        encoding="utf-8",
    )
    (root / ".config" / "opentofu").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "opentofu" / "credentials.tfrc.json").write_text(
        '{\n  "credentials": {\n    "app.terraform.io": {\n'
        '      "token": "' + DUMMIES["hashicorp_tf_api_token"] + '"\n'
        '    }\n  }\n}\n',
        encoding="utf-8",
    )

    # --- Windmill CLI (windmill):
    # ~/.config/windmill/remotes.ndjson and
    # ~/.config/windmill/instances.ndjson
    # The CLI's workspace / instance profile
    # stores; each line is one JSON object whose
    # `token` field holds the API token in
    # plaintext (caught by the existing
    # generic_assignment pattern). The
    # ("remotes.ndjson", "generic_assignment")
    # and ("instances.ndjson",
    # "generic_assignment") EXPECTED pairs are
    # added with this target.
    (root / ".config" / "windmill").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "windmill" / "remotes.ndjson").write_text(
        "{\"remote\": \"https://app.windmill.dev/\", "
        "\"workspaceId\": \"fixture\", \"name\": \"fixture\", "
        "\"token\": \"" + DUMMIES["generic_assignment"] + "\"}\n",
        encoding="utf-8",
    )
    (root / ".config" / "windmill" / "instances.ndjson").write_text(
        "{\"remote\": \"https://app.windmill.dev/\", "
        "\"name\": \"fixture\", "
        "\"token\": \"" + DUMMIES["generic_assignment"] + "\", "
        "\"prefix\": \"\"}\n",
        encoding="utf-8",
    )

    # --- Paperspace (paperspace):
    # ~/.paperspace/config.json and
    # ~/.paperspace/credentials.toml
    # The legacy Paperspace / Gradient CLIs cache
    # the API key as the `apiKey` field of
    # config.json (caught by the existing
    # generic_assignment pattern), and the current
    # pspace CLI stores per-team API keys in the
    # [keys] table of credentials.toml (caught by
    # the dedicated paperspace_api_key pattern).
    # The ("config.json", "generic_assignment")
    # EXPECTED pair already exists from other
    # targets, so only the
    # ("credentials.toml", "paperspace_api_key")
    # pair is added with this target.
    (root / ".paperspace").mkdir(parents=True, exist_ok=True)
    (root / ".paperspace" / "config.json").write_text(
        "{\n"
        '  "apiKey": "' + DUMMIES["generic_assignment"] + '",\n'
        '  "name": "fixture-token"\n'
        "}\n",
        encoding="utf-8",
    )
    (root / ".paperspace" / "credentials.toml").write_text(
        "version = 1\n"
        "\n"
        "[keys]\n"
        'fixture-team = "' + DUMMIES["paperspace_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- Turborepo (turborepo):
    # ~/.config/turborepo/auth.json and
    # ~/.config/turborepo/config.json
    # The CLI's global token stores; auth.json
    # holds the OAuth session token / refreshToken
    # and config.json holds the legacy `token`
    # value, both in plaintext JSON (caught by the
    # existing generic_assignment pattern). The
    # ("auth.json", "generic_assignment") and
    # ("config.json", "generic_assignment")
    # EXPECTED pairs already exist from other
    # targets, so no new pair is added with this
    # target (daytona precedent).
    (root / ".config" / "turborepo").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "turborepo" / "auth.json").write_text(
        "{\n"
        '  "token": "' + DUMMIES["generic_assignment"] + '",\n'
        '  "refreshToken": "' + DUMMIES["generic_assignment"] + '",\n'
        '  "expiresAt": 1799999999\n'
        "}\n",
        encoding="utf-8",
    )
    (root / ".config" / "turborepo" / "config.json").write_text(
        "{\n"
        '  "token": "' + DUMMIES["generic_assignment"] + '"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Keycloak Admin CLI (kcadm):
    # ~/.keycloak/kcadm.config
    # The CLI's saved session config file; the
    # truststore password is the top-level
    # `trustpass` value in plaintext JSON
    # (caught by the dedicated kcadm_trustpass
    # pattern).
    (root / ".keycloak").mkdir(parents=True, exist_ok=True)
    (root / ".keycloak" / "kcadm.config").write_text(
        "{\n"
        '  "serverUrl": "http://localhost:8080",\n'
        '  "realm": "master",\n'
        '  "trustpass": "' + DUMMIES["kcadm_trustpass"] + '"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Zapier Platform CLI (zapier-cli):
    # ~/.zapierrc
    # The CLI's saved deploy-key file; the key is
    # the `deployKey` value in plaintext JSON
    # (caught by the dedicated zapier_deploy_key
    # pattern).
    (root / ".zapierrc").write_text(
        "{\n"
        '  "deployKey": "' + DUMMIES["zapier_deploy_key"] + '"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Argo Workflows CLI (argo-workflows):
    # ~/.config/argo/tokens.json
    # The CLI's saved SSO tokens file; each value
    # is a `Bearer <redacted>` token string in plaintext
    # JSON (caught by the dedicated
    # argo_workflows_token pattern).
    (root / ".config" / "argo").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "argo" / "tokens.json").write_text(
        "{\n"
        '  "https://argo.example.com:443": "' + DUMMIES["argo_workflows_token"] + '"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- vCluster CLI (vcluster):
    # ~/.vcluster/config.json
    # The CLI's JSON config file; the platform
    # section's `accesskey` field holds the platform
    # access key in plaintext (caught by the
    # dedicated vcluster_access_key pattern).
    (root / ".vcluster").mkdir(parents=True, exist_ok=True)
    (root / ".vcluster" / "config.json").write_text(
        "{\n"
        '  "platform": {\n'
        '    "host": "https://platform.example.com",\n'
        '    "accesskey": "' + DUMMIES["vcluster_access_key"] + '"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # --- PostHog CLI (posthog-cli):
    # ~/.posthog/credentials.json
    # The CLI's JSON credentials file; the stored
    # personal API token (phx_ prefix) is caught by
    # the existing posthog_api_key pattern and by
    # generic_assignment on the api_key assignment.
    (root / ".posthog").mkdir(parents=True, exist_ok=True)
    (root / ".posthog" / "credentials.json").write_text(
        "{\n"
        '  "https://us.posthog.com": {\n'
        '    "api_key": "' + DUMMIES["posthog_api_key"] + '",\n'
        '    "project_id": "12345",\n'
        '    "host": "https://us.posthog.com"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # --- Momento CLI (momento):
    # ~/.momento/credentials
    # The CLI's INI credentials file; the `token` line
    # holds a v1 / disposable token in plaintext
    # (caught by the existing generic_assignment
    # pattern) and the `api_key_v2` line holds the
    # current v2 API key in plaintext (caught by the
    # dedicated momento_api_key_v2 pattern).
    (root / ".momento").mkdir(parents=True, exist_ok=True)
    (root / ".momento" / "credentials").write_text(
        "[default]\n"
        "token=" + DUMMIES["generic_assignment"] + "\n"
        "api_key_v2=" + DUMMIES["momento_api_key_v2"] + "\n"
        "endpoint=api.example.com\n",
        encoding="utf-8",
    )

    # --- Dagster Cloud CLI (dagster-cloud):
    # ~/.dagster_cloud_cli/config
    # The CLI's YAML config file; the `user_token` field
    # holds the Dagster+ user token in plaintext (caught
    # by the existing generic_assignment pattern). The
    # ("config", "generic_assignment") EXPECTED pair
    # already exists from earlier targets, so none is
    # added.
    (root / ".dagster_cloud_cli").mkdir(parents=True, exist_ok=True)
    (root / ".dagster_cloud_cli" / "config").write_text(
        "organization: myorg\n"
        "user_token: " + DUMMIES["generic_assignment"] + "\n"
        "default_deployment: prod\n",
        encoding="utf-8",
    )

    # --- dstack CLI (dstack): ~/.dstack/config.yml
    # The CLI's project config file; each project's
    # `token` YAML field holds the dstack user token
    # in plaintext (caught by the existing
    # generic_assignment pattern). The ("config.yml",
    # "generic_assignment") EXPECTED pair already
    # exists from earlier targets, so none is added.
    (root / ".dstack").mkdir(parents=True, exist_ok=True)
    (root / ".dstack" / "config.yml").write_text(
        "projects:\n"
        "  - name: main\n"
        "    url: http://127.0.0.1:3000\n"
        "    token: " + DUMMIES["generic_assignment"] + "\n"
        "    default: true\n",
        encoding="utf-8",
    )

    # --- Upbound up CLI (upbound): ~/.up/config.json
    # The CLI's profile config file; each profile's
    # `session` JSON field holds the Upbound session
    # token in plaintext (caught by the dedicated
    # upbound_session_token pattern).
    (root / ".up").mkdir(parents=True, exist_ok=True)
    (root / ".up" / "config.json").write_text(
        "{\n"
        '  "upbound": {\n'
        '    "default": "default",\n'
        '    "profiles": {\n'
        '      "default": {\n'
        '        "id": "user@example.com",\n'
        '        "type": "user",\n'
        '        "session": "' + DUMMIES["upbound_session_token"] + '",\n'
        '        "account": "my-org"\n'
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # --- Codefresh CLI (codefresh): ~/.cfconfig
    # The CLI's authentication contexts file; each
    # context's `apiKey:` line holds the account API
    # key in plaintext YAML (caught by the existing
    # generic_assignment pattern; the nzbhydra_api_key
    # pattern, which anchors on an apiKey assignment,
    # also fires -- the Immich precedent).
    (root / ".cfconfig").write_text(
        "current-context: default\n"
        "contexts:\n"
        "  default:\n"
        "    type: APIKeyContext\n"
        "    name: default\n"
        "    url: https://g.codefresh.io\n"
        "    apiKey: " + DUMMIES["codefresh_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- Infisical CLI (infisical): ~/.infisical/infisical-config.json
    # The CLI's global config file; its
    # `vaultBackendPassphrase` field holds the file
    # vault backend passphrase in plaintext JSON
    # (caught by the dedicated
    # infisical_vault_passphrase pattern).
    (root / ".infisical").mkdir(parents=True, exist_ok=True)
    (root / ".infisical" / "infisical-config.json").write_text(
        "{\n"
        '  "loggedInUserEmail": "user@example.com",\n'
        '  "vaultBackendType": "file",\n'
        '  "vaultBackendPassphrase": "' + DUMMIES["infisical_vault_passphrase"] + '"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Clerk CLI (clerk-cli): ~/.config/clerk-cli/config.json
    # `clerk auth login` persists credentials and
    # config in this JSON file (its token values sit
    # on `access_token:` / `refresh_token:` lines).
    (root / ".config" / "clerk-cli").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "clerk-cli" / "config.json").write_text(
        "{\n"
        '  "access_token": "' + DUMMIES["generic_assignment"] + '",\n'
        '  "refresh_token": "' + DUMMIES["generic_assignment"] + '"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Akeyless CLI (akeyless): ~/.akeyless/profiles/default.toml
    # `akeyless configure` stores the profile (including
    # its access_key for access_key auth) in this
    # plaintext TOML file (its ["default"] section
    # carries access_key, caught by the dedicated
    # akeyless_access_key pattern).
    (root / ".akeyless" / "profiles").mkdir(parents=True, exist_ok=True)
    (root / ".akeyless" / "profiles" / "default.toml").write_text(
        "[\"default\"]\n"
        "access_id = 'p-fixture'\n"
        "access_type = 'access_key'\n"
        "access_key = '" + DUMMIES["generic_assignment"] + "'\n",
        encoding="utf-8",
    )

    # --- UpCloud CLI (upctl): ~/.config/upctl.yaml
    # upctl reads subaccount username/password (or a token)
    # from this plaintext YAML config file.
    (root / ".config").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "upctl.yaml").write_text(
        "username: fixture-user\n"
        "password: " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Exoscale CLI (exo): ~/.config/exoscale/exoscale.toml
    # exo saves each account's API secret in plaintext in
    # this TOML config file.
    (root / ".config" / "exoscale").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "exoscale" / "exoscale.toml").write_text(
        "defaultaccount = \"fixture\"\n"
        "[[accounts]]\n"
        "name = \"fixture\"\n"
        "secret = \"" + DUMMIES["generic_assignment"] + "\"\n",
        encoding="utf-8",
    )

    # --- Tencent Cloud CLI (tccli): ~/.tccli/default.credential
    # tccli configure saves each profile's secretId/secretKey
    # pair in plaintext JSON in ~/.tccli/<profile>.credential.
    (root / ".tccli").mkdir(parents=True, exist_ok=True)
    (root / ".tccli" / "default.credential").write_text(
        "{\n"
        '  "secretId": "' + DUMMIES["tencent_secret_id"] + '",\n'
        '  "secretKey": "' + DUMMIES["generic_assignment"] + '"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Azure CLI (az): ~/.azure/msal_token_cache.json
    # MSAL-based Azure CLI saves its token cache as a plaintext
    # file on Linux/macOS; cached access tokens are JWTs.
    (root / ".azure").mkdir(parents=True, exist_ok=True)
    (root / ".azure" / "msal_token_cache.json").write_text(
        "{\n"
        '  "AccessToken": {"credential": "' + DUMMIES["jwt_token"] + '"}\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Google Cloud CLI (gcloud): ~/.config/gcloud/application_default_credentials.json
    # gcloud auth application-default login writes the ADC file
    # in plaintext; an authorized-user ADC holds the OAuth
    # client_secret (GOCSPX-...) alongside the refresh token.
    (root / ".config" / "gcloud").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "gcloud" / "application_default_credentials.json").write_text(
        "{\n"
        '  "client_id": "fixture.apps.googleusercontent.com",\n'
        '  "client_secret": "' + DUMMIES["google_oauth_client_secret"] + '",\n'
        '  "refresh_token": "fixture-refresh-token",\n'
        '  "type": "authorized_user"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- OpenStack CLI (openstack): ~/.config/openstack/clouds.yaml
    # The unified CLI reads cloud definitions from clouds.yaml;
    # each entry's auth: section holds the Keystone password
    # in plaintext.
    (root / ".config" / "openstack").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "openstack" / "clouds.yaml").write_text(
        "clouds:\n"
        "  fixture:\n"
        "    auth:\n"
        "      auth_url: https://keystone.example.com:5000/v3\n"
        "      username: fixture\n"
        "      password: " + DUMMIES["generic_assignment"] + "\n"
        "      project_name: fixture\n"
        "    region_name: RegionOne\n",
        encoding="utf-8",
    )

    # --- OpenNebula CLI: ~/.one/one_auth
    (root / ".one").mkdir(parents=True, exist_ok=True)
    (root / ".one" / "one_auth").write_text(
        "fixtureuser:" + DUMMIES["opennebula_auth_secret"] + "\n",
        encoding="utf-8",
    )

    # --- npm (npm): ~/.npmrc
    # npm's per-user config file; the registry-scoped
    # _authToken line holds the authentication token in
    # plaintext.
    (root / ".npmrc").write_text(
        "//registry.npmjs.org/:_authToken=" + DUMMIES["npm_token"] + "\n",
        encoding="utf-8",
    )

    # --- PyPI (pypirc): ~/.pypirc
    # The package-index config file; its password field
    # holds the PyPI API token in plaintext (username is
    # __token__ for token auth).
    (root / ".pypirc").write_text(
        "[pypi]\nusername = __token__\npassword = " + DUMMIES["pypi_token"] + "\n",
        encoding="utf-8",
    )

    # --- RubyGems (rubygems): ~/.gem/credentials
    # The gem CLI stores the RubyGems.org API key in
    # plaintext YAML in ~/.gem/credentials (chmod 0600).
    (root / ".gem").mkdir(parents=True, exist_ok=True)
    (root / ".gem" / "credentials").write_text(
        "---\n:rubygems_api_key: " + DUMMIES["rubygems_api_token"] + "\n",
        encoding="utf-8",
    )

    # --- NuGet (nuget): ~/.nuget/NuGet/NuGet.Config
    # Feed credentials sit in packageSourceCredentials as
    # a ClearTextPassword value in plaintext XML.
    (root / ".nuget" / "NuGet").mkdir(parents=True, exist_ok=True)
    (root / ".nuget" / "NuGet" / "NuGet.Config").write_text(
        "<configuration>\n  <packageSourceCredentials>\n"
        "    <nuget-org>\n"
        '      <add key="Username" value="api-key" />\n'
        '      <add key="ClearTextPassword" value="'
        + DUMMIES["nuget_api_key"]
        + '" />\n    </nuget-org>\n'
        "  </packageSourceCredentials>\n</configuration>\n",
        encoding="utf-8",
    )

    # --- Cargo (cargo): ~/.cargo/credentials.toml
    # `cargo login` saves the registry API token in
    # plaintext TOML as token = "..." under [registry].
    (root / ".cargo").mkdir(parents=True, exist_ok=True)
    (root / ".cargo" / "credentials.toml").write_text(
        "[registry]\n"
        'token = "' + DUMMIES["generic_assignment"] + '"\n',
        encoding="utf-8",
    )

    # --- GitLab CLI (glab): ~/.config/glab-cli/config.yml
    # Without a keyring (or in CI), glab stores host tokens
    # in plaintext YAML as token: under hosts.<hostname>.
    (root / ".config" / "glab-cli").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "glab-cli" / "config.yml").write_text(
        "hosts:\n"
        "  gitlab.com:\n"
        '    token: ' + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Stripe CLI (stripe-cli): ~/.config/stripe/config.toml
    # `stripe login` stores the live/test API key in plaintext
    # TOML as live_mode_api_key under a profile table.
    (root / ".config" / "stripe").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "stripe" / "config.toml").write_text(
        "[default]\n"
        'live_mode_api_key = "' + DUMMIES["stripe_secret_key"] + '"\n',
        encoding="utf-8",
    )

    # --- Sentry CLI (sentry-cli): ~/.sentryclirc
    # `sentry-cli login` saves the auth token in plaintext
    # INI as token under [auth] in ~/.sentryclirc.
    (root / ".sentryclirc").write_text(
        "[auth]\n"
        "token = " + DUMMIES["sentry_auth_token"] + "\n",
        encoding="utf-8",
    )

    # --- Composer (composer): ~/.config/composer/auth.json
    # Global credentials are stored in plaintext JSON in
    # the Composer home auth.json; github-oauth holds a
    # GitHub personal access token.
    composer_dir = root / ".config" / "composer"
    composer_dir.mkdir(parents=True, exist_ok=True)
    (composer_dir / "auth.json").write_text(
        "{\"github-oauth\": {\"github.com\": \""
        + DUMMIES["github_token_classic"] + "\"}}\n",
        encoding="utf-8",
    )

    # --- Turso CLI (turso):
    # ~/.config/turso/settings.json (Linux) and
    # ~/Library/Application Support/turso/settings.json
    # (macOS). `turso auth login` persists the
    # platform JWT in this file in plaintext JSON.
    turso_dir = root / ".config" / "turso"
    turso_dir.mkdir(parents=True, exist_ok=True)
    (turso_dir / "settings.json").write_text(
        "{\"token\": \"" + DUMMIES["jwt_token"] + "\", "
        + "\"organization\": \"fixture-org\", "
        + "\"username\": \"fixture-user\"}\n",
        encoding="utf-8",
    )
    turso_mac_dir = (
        root / "Library" / "Application Support" / "turso"
    )
    turso_mac_dir.mkdir(parents=True, exist_ok=True)
    (turso_mac_dir / "settings.json").write_text(
        "{\"token\": \"" + DUMMIES["jwt_token"] + "\"}\n",
        encoding="utf-8",
    )

    # --- Firebase CLI (firebase):
    # ~/.config/configstore/firebase-tools.json.
    # `firebase login` persists the Google OAuth
    # access token in this file in plaintext JSON
    # under user.tokens.
    firebase_dir = root / ".config" / "configstore"
    firebase_dir.mkdir(parents=True, exist_ok=True)
    (firebase_dir / "firebase-tools.json").write_text(
        "{\"user\": {\"email\": \"fixture@example.com\", "
        + "\"tokens\": {\"access_token\": \""
        + DUMMIES["google_oauth_access_token"] + "\", "
        + "\"refresh_token\": \"fixture-refresh-token\"}}}\n",
        encoding="utf-8",
    )

    # --- Databricks CLI (databricks):
    # ~/.databrickscfg. `databricks configure --token`
    # persists the personal access token in this file
    # in plaintext INI under a profile's `token =`.
    (root / ".databrickscfg").write_text(
        "[DEFAULT]\n"
        + "host = https://fixture.cloud.databricks.com\n"
        + "token = " + DUMMIES["databricks_token"] + "\n",
        encoding="utf-8",
    )

    # --- InfluxDB CLI (influxdb):
    # ~/.influxdbv2/configs. `influx config create`
    # persists each profile's API token in this file
    # in plaintext as `token = ...`.
    influx_dir = root / ".influxdbv2"
    influx_dir.mkdir(parents=True, exist_ok=True)
    (influx_dir / "configs").write_text(
        "[default]\n"
        + "  url = http://localhost:8086\n"
        + "  token = " + DUMMIES["generic_assignment"] + "\n"
        + "  org = fixture-org\n"
        + "  active = true\n",
        encoding="utf-8",
    )

    # --- rclone (rclone):
    # ~/.config/rclone/rclone.conf. Every remote's
    # credentials live in this one INI file: OAuth
    # token JSON inline, client_secret in plaintext,
    # passwords only reversibly obscured.
    rclone_dir = root / ".config" / "rclone"
    rclone_dir.mkdir(parents=True, exist_ok=True)
    (rclone_dir / "rclone.conf").write_text(
        "[fixturedrive]\n"
        + "type = drive\n"
        + "client_secret = " + DUMMIES["generic_assignment"] + "\n"
        + "token = {\"access_token\":\"" + DUMMIES["google_oauth_access_token"] + "\",\"token_type\":\"Bearer\",\"refresh_token\":\"fixture-refresh-token\",\"expiry\":\"2026-01-01T00:00:00Z\"}\n",
        encoding="utf-8",
    )

    # --- s3cmd (s3cmd):
    # ~/.s3cfg. `s3cmd --configure` saves the S3 access key
    # pair in plaintext INI as access_key / secret_key
    # entries (s3cmd docs: the default configuration file
    # is ~/.s3cfg).
    (root / ".s3cfg").write_text(
        "[default]\n"
        + "access_key = " + DUMMIES["aws_access_key_id"] + "\n"
        + "secret_key = " + DUMMIES["generic_assignment"] + "\n"
        + "host_base = https://s3.amazonaws.com\n",
        encoding="utf-8",
    )

    # --- MySQL client (mysql): ~/.my.cnf
    # MySQL client programs read user-specific options from
    # ~/.my.cnf; the [client] section can hold the password
    # in plaintext (MySQL password-security guidelines).
    (root / ".my.cnf").write_text(
        "[client]\n"
        + "user = fixture\n"
        + "password = " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- MongoDB Atlas CLI (atlascli):
    # ~/.config/atlascli/config.toml. Profiles store the
    # public_api_key / private_api_key pair (MongoDB Atlas
    # CLI docs: config.toml lives under
    # $XDG_CONFIG_HOME/atlascli, default ~/.config/atlascli).
    atlas_dir = root / ".config" / "atlascli"
    atlas_dir.mkdir(parents=True, exist_ok=True)
    (atlas_dir / "config.toml").write_text(
        "[default]\n"
        + "private_api_key = \"" + DUMMIES["generic_assignment"] + "\"\n",
        encoding="utf-8",
    )

    # --- MinIO Client (minio-mc):
    # ~/.mc/config.json. `mc alias set` saves each alias's
    # accessKey / secretKey pair in plaintext JSON (MinIO
    # Client docs: mc stores all configuration in
    # ~/.mc/config.json by default).
    mc_dir = root / ".mc"
    mc_dir.mkdir(parents=True, exist_ok=True)
    (mc_dir / "config.json").write_text(
        "{\"version\": \"10\", \"aliases\": {\"local\": {"
        + "\"url\": \"http://localhost:9000\", "
        + "\"accessKey\": \"" + DUMMIES["aws_access_key_id"] + "\", "
        + "\"secretKey\": \"not-a-pattern-dummy\", "
        + "\"api\": \"S3v4\", \"path\": \"off\"}}}",
        encoding="utf-8",
    )

    # --- Prefect (prefect):
    # ~/.prefect/profiles.toml. Prefect profiles hold the
    # PREFECT_API_KEY entry in plaintext TOML (Prefect
    # settings docs: profiles live at ~/.prefect/profiles.toml
    # by default).
    prefect_dir = root / ".prefect"
    prefect_dir.mkdir(parents=True, exist_ok=True)
    (prefect_dir / "profiles.toml").write_text(
        'active = "fixture"\n'
        + "\n"
        + "[profiles.fixture]\n"
        + 'PREFECT_API_URL = "https://api.prefect.cloud/api"\n'
        + 'PREFECT_API_KEY = "' + DUMMIES["prefect_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- PostgreSQL pg_service (pgservice):
    # ~/.pg_service.conf. libpq reads named connection
    # services from this file as keyword=value lines,
    # and the password keyword can store a connection
    # password in plaintext (PostgreSQL libpq
    # documentation).
    (root / ".pg_service.conf").write_text(
        "[mydb]\n"
        "host=db.example.com\n"
        "dbname=appdb\n"
        "user=dbuser\n"
        "password=" + DUMMIES["pgservice_password"] + "\n",
        encoding="utf-8",
    )

    # --- PostgreSQL pgpass (pgpass):
    # ~/.pgpass. libpq reads connection passwords from this
    # plaintext file, one per line as
    # hostname:port:database:username:password
    # (PostgreSQL libpq documentation).
    (root / ".pgpass").write_text(
        "# hostname:port:database:username:password\n"
        + "db.example.com:5432:appdb:dbuser:" + DUMMIES["pgpass_password"] + "\n",
        encoding="utf-8",
    )

    # --- Git credential store (git-credentials):
    # ~/.git-credentials and ~/.config/git/credentials.
    # git-credential-store saves passwords unencrypted in
    # plaintext, one per line as https://user:pass@host
    # (git-credential-store documentation).
    (root / ".git-credentials").write_text(
        "https://fixtureuser:" + DUMMIES["git_credentials_password"] + "@git.example.com\n",
        encoding="utf-8",
    )
    git_creds_dir = root / ".config" / "git"
    git_creds_dir.mkdir(parents=True, exist_ok=True)
    (git_creds_dir / "credentials").write_text(
        "https://fixtureuser:" + DUMMIES["git_credentials_password"] + "@git.example.com\n",
        encoding="utf-8",
    )

    # --- Apache Maven (maven):
    # ~/.m2/settings.xml. Maven's settings reference: user
    # settings live there and <server> password elements are
    # plain-text in settings.xml.
    maven_dir = root / ".m2"
    maven_dir.mkdir(parents=True, exist_ok=True)
    (maven_dir / "settings.xml").write_text(
        "<settings><servers><server><id>fixture</id>"
        + "<username>fixtureuser</username>"
        + "<password>" + DUMMIES["maven_settings_password"] + "</password>"
        + "</server></servers></settings>\n",
        encoding="utf-8",
    )

    # --- Gradle (gradle):
    # ~/.gradle/gradle.properties. Gradle's directory docs:
    # the Gradle User Home (~/.gradle) holds the global
    # gradle.properties; publishing credentials are commonly
    # kept there as plain-text properties.
    gradle_dir = root / ".gradle"
    gradle_dir.mkdir(parents=True, exist_ok=True)
    (gradle_dir / "gradle.properties").write_text(
        "fixture_password=" + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Poetry (poetry):
    # ~/.config/pypoetry/auth.toml. Poetry's configuration
    # docs: the config directory defaults to
    # ~/.config/pypoetry (XDG), and repository credentials
    # fall back to plaintext storage in auth.toml when no
    # keyring is available (or the keyring is disabled).
    poetry_dir = root / ".config" / "pypoetry"
    poetry_dir.mkdir(parents=True, exist_ok=True)
    (poetry_dir / "auth.toml").write_text(
        "[http-basic.fixture]\n"
        "username = \"fixture-user\"\n"
        "password = \"" + DUMMIES["generic_assignment"] + "\"\n",
        encoding="utf-8",
    )

    # --- Boto (boto):
    # ~/.boto. Google Cloud's boto configuration file
    # documentation: the default location is ~/.boto and
    # the [Credentials] section holds the AWS / GS access
    # key pairs in plaintext.
    (root / ".boto").write_text(
        "[Credentials]\n"
        "aws_secret_access_key = " + DUMMIES["generic_assignment"] + "\n"
        "gs_secret_access_key = " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Mercurial (mercurial):
    # ~/.hgrc and ~/.config/hg/hgrc. Mercurial's hgrc(5)
    # documentation: those are the per-user configuration
    # files and the [auth] section holds
    # <name>.password entries in plaintext.
    (root / ".hgrc").write_text(
        "[auth]\n"
        "fixture.prefix = hg.example.com\n"
        "fixture.username = fixtureuser\n"
        "fixture.password = " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )
    hg_dir = root / ".config" / "hg"
    hg_dir.mkdir(parents=True, exist_ok=True)
    (hg_dir / "hgrc").write_text(
        "[auth]\n"
        "fixture.prefix = hg.example.com\n"
        "fixture.username = fixtureuser\n"
        "fixture.password = " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Subversion (subversion):
    # ~/.subversion/auth/svn.simple/<hash>. The Subversion
    # book (Client Credentials Caching): credentials are
    # cached under ~/.subversion/auth/, and the simple
    # provider's files hold the password in plaintext in
    # hash dump format (key line, V line, value line).
    svn_dir = root / ".subversion" / "auth" / "svn.simple"
    svn_dir.mkdir(parents=True, exist_ok=True)
    (svn_dir / "deadbeefcafebabe0123456789abcdef").write_text(
        "K 8\n"
        "username\n"
        "V 11\n"
        "fixtureuser\n"
        "K 8\n"
        "password\n"
        "V 24\n"
        + DUMMIES["svn_simple_password"] + "\n"
        "END\n",
        encoding="utf-8",
    )

    # --- Argo CD CLI (argocd):
    # ~/.config/argocd/config. `argocd login` writes the
    # session JWT in plaintext YAML as the auth-token
    # field of the server / user entries (Argo CD CLI
    # docs: the --config default path).
    argocd_dir = root / ".config" / "argocd"
    argocd_dir.mkdir(parents=True, exist_ok=True)
    (argocd_dir / "config").write_text(
        "contexts:\n"
        + "- name: fixture\n"
        + "  server: https://argocd.example.com\n"
        + "  user: fixture\n"
        + "current-context: fixture\n"
        + "servers:\n"
        + "- server: https://argocd.example.com\n"
        + "users:\n"
        + "- auth-token: " + DUMMIES["jwt_token"] + "\n"
        + "  name: fixture\n",
        encoding="utf-8",
    )

    # --- Helm (helm):
    # ~/.config/helm/registry/config.json. `helm registry
    # login` stores OCI registry credentials in the auths
    # map as base64 user:password (Helm CLI docs: the
    # --registry-config default path).
    helm_dir = root / ".config" / "helm" / "registry"
    helm_dir.mkdir(parents=True, exist_ok=True)
    (helm_dir / "config.json").write_text(
        "{\n"
        + '  "auths": {\n'
        + '    "ghcr.io": {\n'
        + '      "auth": "' + DUMMIES["docker_registry_auth"] + '"\n'
        + "    }\n"
        + "  }\n"
        + "}\n",
        encoding="utf-8",
    )

    # ~/.config/helm/repositories.yaml. Per the Helm
    # source (pkg/repo/v1/chartrepo.go), chart repository
    # entries carry username/password fields serialized
    # into repositories.yaml, so `helm repo add
    # --username/--password` leaves the password there in
    # plaintext. A second entry without credentials (empty
    # password) must not fire.
    (helm_dir.parent / "repositories.yaml").write_text(
        "apiVersion: \"\"\n"
        "generated: \"2026-12-18T00:00:00Z\"\n"
        "repositories:\n"
        "- caFile: \"\"\n"
        "  certFile: \"\"\n"
        "  keyFile: \"\"\n"
        "  name: private-charts\n"
        "  password: " + DUMMIES["helm_repository_password"] + "\n"
        "  url: https://charts.example.invalid\n"
        "  username: appuser\n"
        "- name: public-charts\n"
        "  password: \"\"\n"
        "  url: https://charts-public.example.invalid\n"
        "  username: \"\"\n",
        encoding="utf-8",
    )

    # --- Podman (podman):
    # ~/.config/containers/auth.json. `podman login`
    # stores registry credentials in the auths map as
    # base64 user:password (containers-auth.json(5)).
    podman_dir = root / ".config" / "containers"
    podman_dir.mkdir(parents=True, exist_ok=True)
    (podman_dir / "auth.json").write_text(
        "{\n"
        + '  "auths": {\n'
        + '    "quay.io": {\n'
        + '      "auth": "' + DUMMIES["docker_registry_auth"] + '"\n'
        + "    }\n"
        + "  }\n"
        + "}\n",
        encoding="utf-8",
    )

    # --- Docker (docker):
    # ~/.docker/config.json. `docker login` without a
    # credential store stores registry credentials in
    # the auths map as base64 user:password, plus a
    # plaintext identitytoken when one is issued.
    docker_dir = root / ".docker"
    docker_dir.mkdir(parents=True, exist_ok=True)
    (docker_dir / "config.json").write_text(
        "{\n"
        + '  "auths": {\n'
        + '    "https://index.docker.io/v1/": {\n'
        + '      "auth": "' + DUMMIES["docker_registry_auth"] + '"\n'
        + "    }\n"
        + "  },\n"
        + '  "identitytoken": "' + DUMMIES["generic_assignment"] + '"\n'
        + "}\n",
        encoding="utf-8",
    )

    # --- dockercfg (dockercfg): ~/.dockercfg
    # The legacy Docker client credential file, last in
    # the containers-auth.json(5) credential search path,
    # with the same auths map shape as the modern config.
    (root / ".dockercfg").write_text(
        "{\n"
        + '  "auths": {\n'
        + '    "https://index.docker.io/v1/": {\n'
        + '      "auth": "' + DUMMIES["docker_registry_auth"] + '"\n'
        + "    }\n"
        + "  }\n"
        + "}\n",
        encoding="utf-8",
    )

    # --- bunfig (bunfig): ~/.bunfig.toml
    # The global Bun configuration file, whose
    # [install.scopes] entries can hold a private
    # registry token / password in plaintext.
    (root / ".bunfig.toml").write_text(
        "[install.scopes]\n"
        + '  "@myorg" = { token = "' + DUMMIES["generic_assignment"] + '", url = "https://registry.example.com/" }\n'
        + '  "@other" = { username = "fixtureuser", password = "' + DUMMIES["generic_assignment"] + '", url = "https://registry.example.com/" }\n',
        encoding="utf-8",
    )

    # --- hasura (hasura): ~/.hasura/config.json
    # The Hasura CLI global configuration file, whose
    # access_token field holds the Hasura Cloud access
    # token written by the login flow in plaintext JSON.
    hasura_dir = root / ".hasura"
    hasura_dir.mkdir(parents=True, exist_ok=True)
    (hasura_dir / "config.json").write_text(
        "{\n"
        + '  "uuid": "00000000-0000-0000-0000-000000000000",\n'
        + '  "access_token": "' + DUMMIES["generic_assignment"] + '"\n'
        + "}\n",
        encoding="utf-8",
    )

    # --- okteto (okteto): ~/.okteto/context/config.json
    # The Okteto CLI context store file, whose per-context
    # token field holds the Personal Access Token written
    # by `okteto context use --token` in plaintext JSON.
    okteto_dir = root / ".okteto" / "context"
    okteto_dir.mkdir(parents=True, exist_ok=True)
    (okteto_dir / "config.json").write_text(
        "{\n"
        + '  "contexts": [\n'
        + '    {\n'
        + '      "name": "https://okteto.example.com",\n'
        + '      "namespace": "user",\n'
        + '      "token": "' + DUMMIES["generic_assignment"] + '",\n'
        + '      "isOkteto": true\n'
        + '    }\n'
        + '  ],\n'
        + '  "current-context": "https://okteto.example.com"\n'
        + "}\n",
        encoding="utf-8",
    )

    # --- cbsh (cbsh): ~/.cbsh/config and ~/.cbsh/credentials
    # The Couchbase Shell config files, whose [[cluster]]
    # entries hold the cluster password in plaintext TOML.
    cbsh_dir = root / ".cbsh"
    cbsh_dir.mkdir(parents=True, exist_ok=True)
    cbsh_body = (
        "version = 1\n"
        + "\n"
        + "[[cluster]]\n"
        + 'identifier = "local"\n'
        + 'connstr = "couchbase://localhost"\n'
        + 'username = "Administrator"\n'
        + 'password = "' + DUMMIES["generic_assignment"] + '"\n'
    )
    (cbsh_dir / "config").write_text(cbsh_body, encoding="utf-8")
    (cbsh_dir / "credentials").write_text(cbsh_body, encoding="utf-8")

    # --- Snowflake (snowflake):
    # ~/.snowflake/connections.toml. Named connections
    # may hold the account password in this file in
    # plaintext as `password = ...`.
    snowflake_dir = root / ".snowflake"
    snowflake_dir.mkdir(parents=True, exist_ok=True)
    (snowflake_dir / "connections.toml").write_text(
        "[myconnection]\n"
        + "account = \"fixture-account\"\n"
        + "user = \"fixture-user\"\n"
        + "password = " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- PlanetScale CLI (pscale):
    # ~/.config/planetscale/access-token
    # `pscale auth login` falls back to storing the
    # raw access token in this plain file when no
    # system keyring is available.
    pscale_dir = root / ".config" / "planetscale"
    pscale_dir.mkdir(parents=True, exist_ok=True)
    (pscale_dir / "access-token").write_text(
        DUMMIES["planetscale_token"] + "\n",
        encoding="utf-8",
    )

    # --- Doppler (doppler): ~/.doppler/.doppler.yaml
    # `doppler login` / `doppler configure set token`
    # store the token under `scoped:` in the global
    # CLI config file (keyring fallback = plaintext).
    doppler_dir = root / ".doppler"
    doppler_dir.mkdir(parents=True, exist_ok=True)
    (doppler_dir / ".doppler.yaml").write_text(
        "scoped:\n"
        "  /:\n"
        "    token: " + DUMMIES["doppler_token"] + "\n",
        encoding="utf-8",
    )

    # --- ngrok (ngrok): ~/.config/ngrok/ngrok.yml
    # `ngrok config add-authtoken` writes the authtoken
    # into the agent config file in plaintext.
    ngrok_dir = root / ".config" / "ngrok"
    ngrok_dir.mkdir(parents=True, exist_ok=True)
    (ngrok_dir / "ngrok.yml").write_text(
        "version: \"3\"\n"
        "agent:\n"
        "    authtoken: " + DUMMIES["ngrok_authtoken"] + "\n",
        encoding="utf-8",
    )

    # --- GitHub CLI (gh-cli): ~/.config/gh/hosts.yml
    # On machines without an OS keyring, gh falls back to
    # storing the OAuth token in plaintext hosts.yml.
    gh_dir = root / ".config" / "gh"
    gh_dir.mkdir(parents=True, exist_ok=True)
    (gh_dir / "hosts.yml").write_text(
        "github.com:\n"
        "    user: fixture\n"
        "    oauth_token: " + DUMMIES["github_token_oauth"] + "\n"
        "    git_protocol: https\n",
        encoding="utf-8",
    )

    # --- hub CLI (hub-cli): ~/.config/hub
    # Per hub(1), hub saves the exchanged OAuth token in
    # ~/.config/hub in plaintext YAML.
    hub_dir = root / ".config"
    hub_dir.mkdir(parents=True, exist_ok=True)
    (hub_dir / "hub").write_text(
        "github.com:\n"
        "- user: fixture\n"
        "  oauth_token: " + DUMMIES["github_token_oauth"] + "\n"
        "  protocol: https\n",
        encoding="utf-8",
    )

    # --- Semgrep CLI and Guardian: ~/.semgrep/*.yml
    semgrep_dir = root / ".semgrep"
    semgrep_dir.mkdir(parents=True, exist_ok=True)
    (semgrep_dir / "settings.yml").write_text(
        "api_token: " + DUMMIES["semgrep_api_token"] + "\n", encoding="utf-8"
    )
    (semgrep_dir / "guardian.yml").write_text(
        "access_token: " + DUMMIES["semgrep_guardian_token"] + "\n", encoding="utf-8"
    )

    # --- Snyk CLI (snyk): ~/.config/configstore/snyk.json
    # After `snyk auth`, the CLI stores the API token in
    # plaintext as the "api" value of this configstore file.
    snyk_dir = root / ".config" / "configstore"
    snyk_dir.mkdir(parents=True, exist_ok=True)
    (snyk_dir / "snyk.json").write_text(
        "{\n"
        "  \"api\": \"" + DUMMIES["snyk_config_api_token"] + "\"\n"
        "}\n",
        encoding="utf-8",
    )

    # --- CircleCI CLI (circleci): ~/.circleci/cli.yml
    # The legacy CLI stores settings, including the personal
    # API token in plaintext under a `token:` key, in this file.
    circleci_dir = root / ".circleci"
    circleci_dir.mkdir(parents=True, exist_ok=True)
    (circleci_dir / "cli.yml").write_text(
        "host: https://circleci.com\n"
        "token: " + DUMMIES["circleci_personal_api_token"] + "\n",
        encoding="utf-8",
    )

    # --- WakaTime CLI (wakatime): ~/.wakatime.cfg
    # wakatime-cli stores settings, including the account
    # API key in plaintext under [settings] api_key, here.
    (root / ".wakatime.cfg").write_text(
        "[settings]\n"
        "api_key = " + DUMMIES["wakatime_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- JFrog CLI (jfrog): ~/.jfrog/jfrog-cli.conf.v6
    # jf stores server entries, including the access token
    # in plaintext under accessToken, in this JSON file.
    jfrog_dir = root / ".jfrog"
    jfrog_dir.mkdir(parents=True, exist_ok=True)
    (jfrog_dir / "jfrog-cli.conf.v6").write_text(
        json.dumps(
            {
                "version": "6",
                "servers": [
                    {
                        "serverId": "fixture",
                        "url": "https://fixture.example.com",
                        "accessToken": DUMMIES["generic_assignment"],
                        "isDefault": True,
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # --- Expo / EAS CLI (expo): ~/.expo/state.json
    # Expo CLI and EAS CLI share ~/.expo for auth sessions;
    # state.json holds the session secret in plaintext JSON
    # under auth.sessionSecret.
    expo_dir = root / ".expo"
    expo_dir.mkdir(parents=True, exist_ok=True)
    (expo_dir / "state.json").write_text(
        json.dumps(
            {
                "auth": {
                    "sessionSecret": DUMMIES["generic_assignment"],
                    "username": "fixture",
                    "userId": "fixture-user-id",
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # --- Aiven CLI (aiven): ~/.config/aiven/aiven-credentials.json
    # `avn user login` writes the access token in plaintext
    # JSON under the auth_token key.
    aiven_dir = root / ".config" / "aiven"
    aiven_dir.mkdir(parents=True, exist_ok=True)
    (aiven_dir / "aiven-credentials.json").write_text(
        json.dumps(
            {
                "auth_token": DUMMIES["generic_assignment"],
                "user_email": "fixture@example.com",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # --- balena CLI (balena): ~/.balena/token
    # `balena login` saves the JWT session token in
    # plaintext to ~/.balena/token (bare token, no key).
    balena_dir = root / ".balena"
    balena_dir.mkdir(parents=True, exist_ok=True)
    (balena_dir / "token").write_text(
        DUMMIES["jwt_token"] + "\n",
        encoding="utf-8",
    )

    # --- Ansible (ansible):
    # ~/.ansible/galaxy_token + ~/.ansible.cfg
    # Per Ansible's configuration documentation,
    # GALAXY_TOKEN_PATH defaults to
    # ~/.ansible/galaxy_token, a file holding the bare
    # Galaxy access token in plaintext; the token can
    # instead sit as a `token = ...` line in the
    # [galaxy] section of ~/.ansible.cfg.
    ansible_dir = root / ".ansible"
    ansible_dir.mkdir(parents=True, exist_ok=True)
    (ansible_dir / "galaxy_token").write_text(
        DUMMIES["ansible_galaxy_token"] + "\n",
        encoding="utf-8",
    )
    (root / ".ansible.cfg").write_text(
        "[galaxy]\ntoken = " + DUMMIES["ansible_cfg_token"] + "\n",
        encoding="utf-8",
    )

    # --- pnpm (pnpm): ~/.config/pnpm/auth.ini +
    # ~/.config/pnpm/config.yaml
    # Per pnpm's authentication-settings documentation,
    # `pnpm login` / `pnpm config set` write the
    # registry _authToken to auth.ini in the pnpm config
    # directory (~/.config/pnpm on Linux), and the
    # global config.yaml there holds tokens under its
    # _auth setting.
    pnpm_dir = root / ".config" / "pnpm"
    pnpm_dir.mkdir(parents=True, exist_ok=True)
    (pnpm_dir / "auth.ini").write_text(
        "//registry.npmjs.org/:_authToken=" + DUMMIES["pnpm_auth_token"] + "\n",
        encoding="utf-8",
    )
    (pnpm_dir / "config.yaml").write_text(
        "_auth:\n  https://registry.npmjs.org:\n    authToken: "
        + DUMMIES["pnpm_auth_token"] + "\n",
        encoding="utf-8",
    )

    # --- Yarn (yarn): ~/.yarnrc + ~/.yarnrc.yml
    # Per Yarn's documentation, Yarn Classic reads
    # ~/.yarnrc (npmAuthToken setting) and Yarn Berry
    # reads ~/.yarnrc.yml (npmRegistries npmAuthToken),
    # both holding the registry token in plaintext.
    (root / ".yarnrc").write_text(
        'npmAuthToken "' + DUMMIES["yarn_auth_token"] + '"\n',
        encoding="utf-8",
    )
    (root / ".yarnrc.yml").write_text(
        'npmRegistries:\n  "https://registry.npmjs.org":\n'
        '    npmAuthToken: "' + DUMMIES["yarn_auth_token"] + '"\n',
        encoding="utf-8",
    )

    # --- Hex (hexpm): ~/.hex/hex.config + ~/.config/hex/hex.config
    # Per the Hex team's guidance and the hex_core
    # CVE-2026-141265 advisory, Hex keeps the API key /
    # OAuth token in hex.config (Erlang-term map shape).
    hex_dir = root / ".hex"
    hex_dir.mkdir(parents=True, exist_ok=True)
    (hex_dir / "hex.config").write_text(
        '#{api_key => <<"' + DUMMIES["hexpm_api_key"] + '">>}\n',
        encoding="utf-8",
    )
    hex_cfg_dir = root / ".config" / "hex"
    hex_cfg_dir.mkdir(parents=True, exist_ok=True)
    (hex_cfg_dir / "hex.config").write_text(
        '#{oauth_token => <<"' + DUMMIES["hexpm_api_key"] + '">>}\n',
        encoding="utf-8",
    )

    # --- Leiningen (leiningen): ~/.lein/profiles.clj + ~/.lein/credentials.clj
    # Per Leiningen's Deploying Libraries guide, the
    # :auth profile in profiles.clj holds plaintext
    # :repository-auth passwords, and credentials.clj is
    # the plaintext credentials map meant to be encrypted
    # into credentials.clj.gpg and then deleted.
    lein_dir = root / ".lein"
    lein_dir.mkdir(parents=True, exist_ok=True)
    (lein_dir / "profiles.clj").write_text(
        '{:user {:plugins []}\n'
        ' :auth {:repository-auth {#"https://repo.example.com/archiva/"\n'
        '                        {:username "deploy-user" :password "'
        + DUMMIES["leiningen_password"] + '"}}}}\n',
        encoding="utf-8",
    )
    (lein_dir / "credentials.clj").write_text(
        '{#"blueant" {:password "' + DUMMIES["leiningen_password"] + '"}}\n',
        encoding="utf-8",
    )

    # --- lein-repl-history (lein-repl-history): ~/.lein/repl-history
    # Per Leiningen's source (src/leiningen/repl.clj),
    # the REPL :history-file defaults to repl-history
    # inside the Leiningen home when there is no
    # project root; lines are stored exactly as
    # entered, so a connection string or a password
    # definition typed at the prompt leaves the
    # credential in plaintext there.
    (lein_dir / "repl-history").write_text(
        '(def conn "postgres://tracefixture:'
        + DUMMIES["lein_repl_history_uri_password"]
        + '@db.example.invalid:5432/app")\n'
        '(def db-password "'
        + DUMMIES["lein_repl_history_password"]
        + '")\n'
        '(+ 1 2)\n',
        encoding="utf-8",
    )

    # --- scilab-history (scilab-history): ~/.Scilab/<version>/.history.scilab
    # Per the scilab(1) man page (FILES section),
    # the history of commands is the .history.scilab
    # file inside SCIHOME, and SCIHOME is
    # ~/.Scilab/<Scilab_version> on Unix; commands
    # are recorded verbatim, so a connection string
    # or an API key assignment typed at the prompt
    # leaves the credential in plaintext there.
    _scilab_dir = root / ".Scilab" / "scilab-2026.1.0"
    _scilab_dir.mkdir(parents=True, exist_ok=True)
    (_scilab_dir / ".history.scilab").write_text(
        'conn = "postgres://tracefixture:'
        + DUMMIES["scilab_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["scilab_history_api_key"]
        + '"\n'
        'x = 1 + 2\n',
        encoding="utf-8",
    )

    # --- gremlin-history (gremlin-history): ~/.gremlin_groovy_history
    # Per the apache/tinkerpop source
    # (ConsoleFs.groovy), the Gremlin Console
    # history file is ~/.gremlin_groovy_history
    # and entered lines are persisted verbatim,
    # so a connection string or an API key
    # assignment typed at the prompt leaves the
    # credential in plaintext there.
    (root / ".gremlin_groovy_history").write_text(
        'System.setProperty("jdbc.url", "postgres://tracefixture:'
        + DUMMIES["gremlin_history_uri_password"]
        + '@db.example.invalid:5432/app")\n'
        'OPENAI_API_KEY = "'
        + DUMMIES["gremlin_history_api_key"]
        + '"\n'
        "g = traversal().withRemote('localhost')\n",
        encoding="utf-8",
    )

    # --- gap-history (gap-history): ~/.gap/history and ~/.gap_hist
    # Per the GAP reference manual (6.9-2), the
    # default history file is "history" in
    # GAPInfo.UserGapRoot (~/.gap by default) or
    # ~/.gap_hist if that directory does not
    # exist, and input lines are persisted
    # verbatim, so a connection string or an API
    # key line typed at the prompt leaves the
    # credential in plaintext there. The fixture
    # plants the fallback location.
    (root / ".gap_hist").write_text(
        'conn := "postgres://tracefixture:'
        + DUMMIES["gap_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'OPENAI_API_KEY = "'
        + DUMMIES["gap_history_api_key"]
        + '";\n'
        "x := 1 + 2;\n",
        encoding="utf-8",
    )

    # --- gp-history (gp-history): ~/.gp_history
    # Per the PARI/GP FAQ and the GP defaults
    # documentation for histfile, gp keeps a
    # history of all input commands in the file
    # named by the histfile default, whose
    # canonical gprc example is ~/.gp_history,
    # and input lines are persisted verbatim,
    # so a connection string or an API key line
    # typed at the prompt leaves the credential
    # in plaintext there.
    (root / ".gp_history").write_text(
        'conn = "postgres://tracefixture:'
        + DUMMIES["gp_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'OPENAI_API_KEY = "'
        + DUMMIES["gp_history_api_key"]
        + '";\n'
        "factor(2^67-1)\n",
        encoding="utf-8",
    )

    # --- crash-history (crash-history):
    # ~/.local/share/Crate/crash_history
    # Per the crash source (crate/crash
    # command.py), the CrateDB shell's default
    # history file is user_data_dir("Crate",
    # "Crate") / "crash_history", and entered
    # statements are persisted verbatim, so a
    # CREATE USER statement carrying a password
    # leaves the credential in plaintext there.
    crash_dir = root / ".local" / "share" / "Crate"
    crash_dir.mkdir(parents=True, exist_ok=True)
    (crash_dir / "crash_history").write_text(
        "CREATE USER app WITH (password = '"
        + DUMMIES["crash_history_password"]
        + "');\n"
        "SELECT 1;\n",
        encoding="utf-8",
    )

    # --- Coursier (coursier): ~/.config/coursier/credentials.properties
    # + ~/.config/coursier/credentials/*.properties
    # + ~/Library/Application Support/Coursier/credentials.properties
    # Per Coursier's official Credentials documentation,
    # the default property file and any .properties files
    # in the credentials/ subdirectory hold plaintext
    # prefix.password entries for private repositories.
    cs_dir = root / ".config" / "coursier"
    (cs_dir / "credentials").mkdir(parents=True, exist_ok=True)
    (cs_dir / "credentials.properties").write_text(
        "simple.username=simple\n"
        "simple.password=" + DUMMIES["coursier_password"] + "\n"
        "simple.host=artifacts.simple.com\n"
        "otherone.username=j\n"
        "otherone.password=" + DUMMIES["coursier_password"] + "\n"
        "otherone.host=nexus.other.com\n",
        encoding="utf-8",
    )
    (cs_dir / "credentials" / "extra.properties").write_text(
        "myrepo.username=myuser\n"
        "myrepo.password=" + DUMMIES["coursier_password"] + "\n"
        "myrepo.host=repo.example.com\n",
        encoding="utf-8",
    )
    cs_mac = root / "Library" / "Application Support" / "Coursier"
    cs_mac.mkdir(parents=True, exist_ok=True)
    (cs_mac / "credentials.properties").write_text(
        "simple.password=" + DUMMIES["coursier_password"] + "\n"
        "simple.host=artifacts.simple.com\n",
        encoding="utf-8",
    )

    # --- Confluent CLI (confluent): ~/.confluent/config.json
    # `confluent login --save` stores credentials in
    # ~/.confluent/config.json, and created API keys and
    # secrets are saved there too; each context's
    # credentials entry holds the API secret in plaintext
    # under a `secret` key.
    confluent_dir = root / ".confluent"
    confluent_dir.mkdir(parents=True, exist_ok=True)
    (confluent_dir / "config.json").write_text(
        json.dumps(
            {
                "current_context": "login-fixture",
                "contexts": {
                    "login-fixture": {
                        "credentials": {
                            "api_keys": {
                                "FIXTUREKEY": {
                                    "key": "FIXTUREKEY",
                                    "secret": DUMMIES["generic_assignment"],
                                }
                            }
                        }
                    }
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # --- Twilio CLI (twilio): ~/.twilio-cli/config.json
    # All Twilio CLI configurations are stored in
    # ~/.twilio-cli/config.json; `twilio login` generates
    # an API key and stores it there with the profile.
    twilio_dir = root / ".twilio-cli"
    twilio_dir.mkdir(parents=True, exist_ok=True)
    (twilio_dir / "config.json").write_text(
        json.dumps(
            {
                "profiles": [
                    {
                        "id": "fixture",
                        "accountSid": "ACfixture",
                        "apiKeySid": DUMMIES["twilio_api_key"],
                        "apiKeySecret": DUMMIES["generic_assignment"],
                    }
                ],
                "activeProfile": "fixture",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # --- Fastly CLI (fastly): ~/.config/fastly/config.toml
    # `fastly auth login` stores a default API token in the
    # CLI config file (~/.config/fastly/config.toml).
    fastly_dir = root / ".config" / "fastly"
    fastly_dir.mkdir(parents=True, exist_ok=True)
    (fastly_dir / "config.toml").write_text(
        "[profile.user]\n"
        + 'token = "'
        + DUMMIES["generic_assignment"]
        + '"\n',
        encoding="utf-8",
    )

    # --- Okta CLI (okta): ~/.okta/okta.yaml
    # Per Okta's official developer documentation, `okta login`
    # stores the Org URL and API Token in ~/.okta/okta.yaml.
    okta_dir = root / ".okta"
    okta_dir.mkdir(parents=True, exist_ok=True)
    (okta_dir / "okta.yaml").write_text(
        "okta:\n"
        "  client:\n"
        '    orgUrl: "https://fixture.okta.com"\n'
        f'    token: "{DUMMIES["generic_assignment"]}"\n',
        encoding="utf-8",
    )

    # --- Salesforce CLI (salesforce): ~/.sfdx/<username>.json
    # Authorizing an org stores one JSON file per username
    # under ~/.sfdx holding accessToken / refreshToken.
    sfdx_dir = root / ".sfdx"
    sfdx_dir.mkdir(parents=True, exist_ok=True)
    (sfdx_dir / "salesforce.json").write_text(
        json.dumps(
            {
                "accessToken": DUMMIES["generic_assignment"],
                "instanceUrl": "https://fixture.salesforce.com",
            }
        ),
        encoding="utf-8",
    )

    # --- Civo CLI (civo): ~/.civo.json
    # `civo apikey add` saves API keys in an "apikeys" map
    # of key-name -> key in plaintext JSON.
    (root / ".civo.json").write_text(
        json.dumps(
            {
                "apikeys": {"fixture": DUMMIES["civo_api_key"]},
                "meta": {"current_apikey": "fixture"},
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # --- Contentful CLI (contentful): ~/.contentfulrc.json
    # `contentful login` saves the management (CMA) token in
    # plaintext JSON under the managementToken key.
    (root / ".contentfulrc.json").write_text(
        json.dumps(
            {"managementToken": DUMMIES["contentful_personal_access_token"]},
            indent=2,
        ),
        encoding="utf-8",
    )

    # --- dbt (dbt): ~/.dbt/profiles.yml
    # dbt stores data platform connection credentials,
    # including the password, in plaintext YAML here.
    dbt_dir = root / ".dbt"
    dbt_dir.mkdir(parents=True, exist_ok=True)
    (dbt_dir / "profiles.yml").write_text(
        chr(10).join(
            [
                "fixture_profile:",
                "  target: dev",
                "  outputs:",
                "    dev:",
                "      type: postgres",
                "      host: fixture.example.com",
                "      user: fixture_user",
                "      password: " + DUMMIES["generic_assignment"],
                "      dbname: fixture_db",
                "",
            ]
        ),
        encoding="utf-8",
    )

    # --- Sanity CLI (sanity): ~/.config/sanity/config.json
    # `sanity login` saves the session token in plaintext
    # JSON under the authToken key.
    sanity_dir = root / ".config" / "sanity"
    sanity_dir.mkdir(parents=True, exist_ok=True)
    (sanity_dir / "config.json").write_text(
        json.dumps(
            {"authToken": DUMMIES["sanity_auth_token"]},
            indent=2,
        ),
        encoding="utf-8",
    )

    # --- Appwrite CLI (appwrite): ~/.appwrite/prefs.json
    # `appwrite login` saves the session cookie and
    # `appwrite client --key` saves a server API key in
    # plaintext JSON in the global prefs file.
    appwrite_dir = root / ".appwrite"
    appwrite_dir.mkdir(parents=True, exist_ok=True)
    (appwrite_dir / "prefs.json").write_text(
        json.dumps(
            {
                "endpoint": "https://cloud.appwrite.io/v1",
                "cookie": DUMMIES["appwrite_session_cookie"],
                "key": DUMMIES["appwrite_api_key"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # --- Convex CLI (convex): ~/.convex/config.json
    # `convex login` saves the user access token in
    # plaintext JSON in the global config file.
    convex_dir = root / ".convex"
    convex_dir.mkdir(parents=True, exist_ok=True)
    (convex_dir / "config.json").write_text(
        json.dumps(
            {
                "accessToken": DUMMIES["convex_access_token"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # --- Datadog dogshell (datadog): ~/.dogrc
    # dogshell stores the API key and application key in
    # plaintext INI in the home directory.
    (root / ".dogrc").write_text(
        "[Connection]\n"
        "apikey = " + DUMMIES["datadog_api_key"] + "\n"
        "appkey = " + DUMMIES["datadog_api_key"] + "\n"
        "api_host = https://api.datadoghq.com\n",
        encoding="utf-8",
    )

    # --- Rancher CLI (rancher): ~/.rancher/cli2.json
    # `rancher login` stores each server's API token in
    # plaintext JSON, split into accessKey / secretKey.
    rancher_dir = root / ".rancher"
    rancher_dir.mkdir(parents=True)
    (rancher_dir / "cli2.json").write_text(
        "{\n"
        '  "Servers": {\n'
        '    "rancher": {\n'
        '      "url": "https://rancher.example.com",\n'
        '      "accessKey": "' + DUMMIES["rancher_access_key"] + '",\n'
        '      "secretKey": "' + DUMMIES["rancher_secret_key"] + '",\n'
        '      "project": "c-xxxxx:p-xxxxx"\n'
        "    }\n"
        "  },\n"
        '  "CurrentServer": "rancher"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Render CLI (render): ~/.render/cli.yaml
    # `render login` stores the CLI token in plaintext YAML.
    render_dir = root / ".render"
    render_dir.mkdir(parents=True)
    (render_dir / "cli.yaml").write_text(
        "token: " + DUMMIES["render_cli_token"] + "\n"
        "workspace:\n"
        "  id: tea-xxxxxxxxxxxxxxxx\n"
        "  name: acme-staging\n"
        "output: interactive\n",
        encoding="utf-8",
    )

    # --- Stellar CLI (stellar): ~/.config/stellar/identity/alice.toml
    # Without --secure-store the secret key is plaintext TOML.
    stellar_dir = root / ".config" / "stellar" / "identity"
    stellar_dir.mkdir(parents=True)
    (stellar_dir / "alice.toml").write_text(
        "secret_key = \"" + DUMMIES["stellar_secret_key"] + "\"\n"
        "public_key = \"G" + "B" * 55 + "\"\n",
        encoding="utf-8",
    )

    # --- Kubo / IPFS (ipfs): ~/.ipfs/config
    # Identity.PrivKey is the node private key in plaintext JSON.
    ipfs_dir = root / ".ipfs"
    ipfs_dir.mkdir(parents=True)
    (ipfs_dir / "config").write_text(
        "{\n"
        "  \"Identity\": {\n"
        "    \"PeerID\": \"12D3KooW" + "A" * 44 + "\",\n"
        "    \"PrivKey\": \"" + DUMMIES["ipfs_privkey"] + "\"\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # --- Grafana grafanactl CLI (grafanactl): ~/.config/grafanactl/config.yaml
    # `grafanactl config set contexts.default.grafana.token ...` writes the
    # service account token into this YAML file in plaintext.
    grafanactl_dir = root / ".config" / "grafanactl"
    grafanactl_dir.mkdir(parents=True, exist_ok=True)
    (grafanactl_dir / "config.yaml").write_text(
        "current-context: default\n"
        "contexts:\n"
        "  default:\n"
        "    grafana:\n"
        "      server: https://grafana.example.com\n"
        "      token: " + DUMMIES["grafana_service_account_token"] + "\n",
        encoding="utf-8",
    )

    # --- SourceHut hut CLI (hut): ~/.config/hut/config
    # The scfg config stores the OAuth2 access token in
    # plaintext as `access-token "<token>"` in an instance block.
    hut_dir = root / ".config" / "hut"
    hut_dir.mkdir(parents=True, exist_ok=True)
    (hut_dir / "config").write_text(
        "instance \"sr.ht\" {\n"
        "  access-token \"" + DUMMIES["sourcehut_access_token"] + "\"\n"
        "}\n",
        encoding="utf-8",
    )

    # --- Elastic Cloud Control ecctl (ecctl): ~/.ecctl/config.json
    # `ecctl init` writes the Elastic Cloud API key in plaintext
    # under the "apikey" key of this JSON config.
    ecctl_dir = root / ".ecctl"
    ecctl_dir.mkdir(parents=True, exist_ok=True)
    (ecctl_dir / "config.json").write_text(
        json.dumps(
            {
                "host": "https://api.elastic-cloud.com",
                "apikey": DUMMIES["elastic_cloud_api_key"],
                "output": "json",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # --- Infracost CLI (infracost): ~/.config/infracost/credentials.yml
    # `infracost auth login` saves the API key in plaintext YAML
    # under the top-level "api_key" key of this file.
    infracost_dir = root / ".config" / "infracost"
    infracost_dir.mkdir(parents=True, exist_ok=True)
    (infracost_dir / "credentials.yml").write_text(
        'version: "0.1"\n'
        + "api_key: " + DUMMIES["infracost_api_key"] + "\n"
        + "pricing_api_endpoint: https://pricing.api.infracost.io\n",
        encoding="utf-8",
    )

    # --- Lacework CLI (lacework): ~/.lacework.toml
    # `lacework configure` saves each profile's api_key /
    # api_secret in plaintext TOML in this file.
    (root / ".lacework.toml").write_text(
        "[default]\n"
        + 'account = "example"\n'
        + 'api_key = "EXAMPLE_KEY"\n'
        + 'api_secret = "' + DUMMIES["lacework_api_secret"] + '"\n'
        + "version = 2\n",
        encoding="utf-8",
    )

    # --- OVHcloud client config (ovh): ~/.ovh.conf
    # The official OVHcloud wrappers read application_secret /
    # consumer_key in plaintext INI from ~/.ovh.conf.
    (root / ".ovh.conf").write_text(
        "[default]\n"
        "endpoint=ovh-eu\n"
        "\n"
        "[ovh-eu]\n"
        "application_key=dummy_app_key_0001\n"
        "application_secret=" + DUMMIES["ovh_application_secret"] + "\n"
        "consumer_key=dummy_consumer_key_0001\n",
        encoding="utf-8",
    )

    # --- Temporal CLI (temporal): ~/.config/temporalio/temporal.yaml
    # `temporal env set --key api-key` stores a Temporal Cloud
    # API key in plaintext YAML in the CLI env file.
    temporal_dir = root / ".config" / "temporalio"
    temporal_dir.mkdir(parents=True, exist_ok=True)
    (temporal_dir / "temporal.yaml").write_text(
        "env:\n"
        "  default:\n"
        "    address: localhost:7233\n"
        "    namespace: default\n"
        "  cloud:\n"
        "    address: mynamespace.tmprl.cloud:7233\n"
        "    api-key: " + DUMMIES["temporal_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- Pinecone CLI (pinecone): ~/.config/pinecone/secrets.yaml
    # The Pinecone CLI stores API keys in secrets.yaml under
    # ~/.config/pinecone/ per the CLI authentication docs.
    pinecone_dir = root / ".config" / "pinecone"
    pinecone_dir.mkdir(parents=True, exist_ok=True)
    (pinecone_dir / "secrets.yaml").write_text(
        "api_key: " + DUMMIES["pinecone_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- IBM Cloud CLI (ibmcloud): ~/.bluemix/config.json
    # ibmcloud login caches the IAM access token (a JWT) and
    # refresh token in the core config file per the CLI SDK.
    ibmcloud_dir = root / ".bluemix"
    ibmcloud_dir.mkdir(parents=True, exist_ok=True)
    (ibmcloud_dir / "config.json").write_text(
        "{\"IAMToken\": \"" + DUMMIES["jwt_token"] + "\"}\n",
        encoding="utf-8",
    )

    # --- Backblaze B2 CLI (b2): ~/.b2_account_info
    # b2 account authorize caches the application key in the
    # account-info SQLite file per the B2 CLI docs; the fixture
    # plants the stored JSON shape as plain text (the scanner
    # reads raw bytes, as it does for other SQLite stores).
    (root / ".b2_account_info").write_text(
        "{\"applicationKey\": \"" + DUMMIES["b2_application_key"] + "\"}\n",
        encoding="utf-8",
    )

    # --- Transifex CLI (transifex): ~/.transifexrc
    # Per the Transifex CLI docs, token auth stores the API
    # token in ~/.transifexrc under the `token` key (the legacy
    # form stores the same token as `password` for user `api`).
    (root / ".transifexrc").write_text(
        "[https://www.transifex.com]\n"
        "rest_hostname = https://rest.api.transifex.com\n"
        "hostname = https://www.transifex.com\n"
        "username = api\n"
        "token = " + DUMMIES["generic_assignment"] + "\n"
        "password = " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- GNU Wget startup file (wgetrc): ~/.wgetrc
    # Per the GNU Wget manual, the user startup file holds
    # http_passwd / passwd / proxy_passwd commands with
    # plaintext passwords.
    (root / ".wgetrc").write_text(
        "http_user = fixtureuser\n"
        "http_passwd = " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- msmtp (msmtp): ~/.msmtprc
    # Per the msmtp manual, the user configuration file
    # holds a `password` command with the SMTP password
    # in cleartext (whitespace-separated, no '=' or ':').
    (root / ".msmtprc").write_text(
        "account fixture\n"
        "host smtp.example.com\n"
        "auth on\n"
        "user fixtureuser\n"
        "password " + DUMMIES["msmtp_password"] + "\n",
        encoding="utf-8",
    )

    # --- fetchmail (fetchmail): ~/.fetchmailrc
    # Per the fetchmail documentation, the per-user
    # configuration file holds the mail-server password
    # in cleartext as a user option
    # (`with password '...'`).
    (root / ".fetchmailrc").write_text(
        "poll pop.example.com proto pop3\n"
        "    user 'fixtureuser' there with password '" + DUMMIES["fetchmail_password"] + "' is fixtureuser here\n",
        encoding="utf-8",
    )

    (root / ".mailrc").write_text(
        "account fixture {\n"
        "  set smtp-auth-password" + "=\"" + DUMMIES["mailrc_password"] + "\"\n"
        "}\n"
        "machine mail.example.com login fixture password " + DUMMIES["mailrc_machine_password"] + "\n",
        encoding="utf-8",
    )

    cloudmonkey_dir = root / ".cloudmonkey"
    cloudmonkey_dir.mkdir(parents=True, exist_ok=True)
    (cloudmonkey_dir / "config").write_text(
        "[server]\n"
        "apikey = " + DUMMIES["cloudmonkey_apikey"] + "\n"
        "secretkey = " + DUMMIES["cloudmonkey_secretkey"] + "\n"
        "password = " + DUMMIES["cloudmonkey_password"] + "\n"
        "[empty]\napikey =\nsecretkey = \npassword = \n",
        encoding="utf-8",
    )

    clash_dir = root / ".config" / "clash"
    clash_dir.mkdir(parents=True, exist_ok=True)
    (clash_dir / "config.yaml").write_text(
        "proxies:\n"
        "  - name: fixture\n"
        "    type: ss\n"
        "    password: " + DUMMIES["clash_proxy_password"] + "\n",
        encoding="utf-8",
    )

    kodi = root / ".kodi" / "userdata"
    kodi.mkdir(parents=True, exist_ok=True)
    (kodi / "passwords.xml").write_text(
        "<passwords>\n"
        "  <path><from>smb://host/share/</from><to>smb://fixture:"
        + DUMMIES["kodi_source_password"] + "@host/share/</to></path>\n"
        "  <path><from>smb://host/public/</from><to>smb://host/public/</to></path>\n"
        "</passwords>\n",
        encoding="utf-8",
    )

    (root / ".condarc").write_text(
        "channels:\n"
        "  - https://conda.anaconda.org/t/" + DUMMIES["conda_token"] + "/fixture\n"
        "custom_channels:\n"
        "  private: https://user:" + DUMMIES["conda_password"] + "@example.com/conda\n"
        "channel_alias: https://conda.example.com/channels\n",
        encoding="utf-8",
    )
    nix = root / ".config" / "nix"
    nix.mkdir(parents=True, exist_ok=True)
    (nix / "nix.conf").write_text(
        "experimental-features = nix-command flakes\n"
        "access-tokens = github.com=" + DUMMIES["nix_token"] + "\n",
        encoding="utf-8",
    )
    clean_nix = root / "nix-clean" / ".config" / "nix"
    clean_nix.mkdir(parents=True, exist_ok=True)
    (clean_nix / "nix.conf").write_text("experimental-features = nix-command flakes\n", encoding="utf-8")
    for directory, option, secret in (
        (root / ".config" / "pip", "index-url", DUMMIES["pip_index_password"]),
        (root / ".pip", "extra-index-url", DUMMIES["pip_extra_index_password"]),
    ):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "pip.conf").write_text(
            "[global]\n" + option + " = https://fixture:" + secret + "@index.example.com/simple\n",
            encoding="utf-8",
        )

    # --- uv (uv): ~/.local/share/uv/credentials/credentials.toml
    # Per uv's HTTP credentials documentation, `uv auth login`
    # writes credentials to a plaintext TOML store at
    # ~/.local/share/uv/credentials/credentials.toml.
    uv_dir = root / ".local" / "share" / "uv" / "credentials"
    uv_dir.mkdir(parents=True, exist_ok=True)
    (uv_dir / "credentials.toml").write_text(
        "[pypi]\n"
        "username = \"__token__\"\n"
        "password = \"" + DUMMIES["generic_assignment"] + "\"\n",
        encoding="utf-8",
    )

    # --- dart-pub (dart-pub): ~/.config/dart/pub-credentials.json
    # and ~/.config/dart/pub-tokens.json
    # Per pub's cache-layout documentation, since Dart 2.15
    # pub stores its OAuth2 credentials (pub-credentials.json)
    # and its hosted-repository secret tokens
    # (pub-tokens.json) in the platform config dir.
    dart_dir = root / ".config" / "dart"
    dart_dir.mkdir(parents=True, exist_ok=True)
    (dart_dir / "pub-credentials.json").write_text(
        "{\"accessToken\": \"" + DUMMIES["generic_assignment"] + "\", "
        "\"refreshToken\": \"" + DUMMIES["generic_assignment"] + "\", "
        "\"tokenEndpoint\": \"https://accounts.google.com/o/oauth2/token\", "
        "\"scopes\": [\"openid\"], \"expiration\": 1760000000000}\n",
        encoding="utf-8",
    )
    (dart_dir / "pub-tokens.json").write_text(
        "{\"https://dart-packages.example.com/\": "
        "{\"token\": \"" + DUMMIES["generic_assignment"] + "\"}}\n",
        encoding="utf-8",
    )

    # --- matrix-commander (matrix-commander):
    # ~/.config/matrix-commander/credentials.json
    # Per the matrix-commander documentation, the
    # first --login run creates a credentials.json
    # holding the homeserver, user id, access token,
    # device id and room id in plaintext, and the
    # program also looks for it in
    # ~/.config/matrix-commander/. The dummy
    # access_token fires the existing
    # generic_assignment pattern (count=1); the
    # ("credentials.json", "generic_assignment")
    # EXPECTED pair already exists from other
    # targets, so no new pair is added.
    mc_dir = root / ".config" / "matrix-commander"
    mc_dir.mkdir(parents=True, exist_ok=True)
    (mc_dir / "credentials.json").write_text(
        "{\n"
        "  \"homeserver\": \"https://matrix.example.org\",\n"
        "  \"user_id\": \"@dummy:matrix.example.org\",\n"
        "  \"access_token\": \"" + DUMMIES["matrix_commander_access_token"] + "\",\n"
        "  \"device_id\": \"DUMMYDEVICE\",\n"
        "  \"room_id\": \"!dummyroom:matrix.example.org\"\n"
        "}\n",
        encoding="utf-8")

    # --- twarc (twarc):
    # ~/.twarc
    # Per the official twarc documentation
    # (twarc1 page), `twarc configure` stores the
    # credentials in a file called .twarc in the
    # home directory, holding the consumer key,
    # consumer secret, access token and access token
    # secret in plaintext; twarc2 can also store the
    # bearer token there. The dummy consumer_secret,
    # access_token, access_token_secret and
    # bearer_token values fire the existing
    # generic_assignment pattern (count=4; the
    # consumer_key value is an identifier and does
    # not fire on its own, probe-confirmed); the
    # (".twarc", "generic_assignment") EXPECTED pair
    # is added with this target because no other
    # target yields a file named ".twarc".
    (root / ".twarc").write_text(
        "{\n"
        "  \"consumer_key\": \"" + DUMMIES["twarc_consumer_key"] + "\",\n"
        "  \"consumer_secret\": \"" + DUMMIES["twarc_consumer_secret"] + "\",\n"
        "  \"access_token\": \"" + DUMMIES["twarc_access_token"] + "\",\n"
        "  \"access_token_secret\": \"" + DUMMIES["twarc_access_token_secret"] + "\",\n"
        "  \"bearer_token\": \"" + DUMMIES["twarc_bearer_token"] + "\"\n"
        "}\n",
        encoding="utf-8")

    # --- kubelogin (kubelogin):
    # ~/.kube/cache/oidc-login/<sha256 digest>
    # Per the kubelogin documentation (int128/
    # kubelogin README), kubelogin writes the ID
    # token and refresh token to a token cache file
    # under the default token cache directory
    # ~/.kube/cache/oidc-login, and the
    # pkg/tokencache/repository documentation states
    # the filename is the sha256 digest of the issuer,
    # a zero character and the client ID (a
    # 64-hex-character name, no extension). The dummy
    # id_token fires the existing jwt pattern and both
    # dummy tokens fire generic_assignment; the
    # (digest-name, "jwt") and (digest-name,
    # "generic_assignment") EXPECTED pairs are added
    # with this target because no other target yields
    # a file with this digest name.
    kubelogin_dir = root / ".kube" / "cache" / "oidc-login"
    kubelogin_dir.mkdir(parents=True, exist_ok=True)
    (kubelogin_dir / "f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687").write_text(
        "{\"id_token\": \"" + DUMMIES["kubelogin_id_token"] + "\", "
        "\"refresh_token\": \"" + DUMMIES["kubelogin_refresh_token"] + "\", "
        "\"token_type\": \"Bearer\"}\n",
        encoding="utf-8")

    # --- minikube (minikube):
    # ~/.minikube/ca.key and
    # ~/.minikube/profiles/minikube/client.key
    # The kubeconfig minikube writes references
    # profiles/<profile>/client.key as the client
    # key, and the ~/.minikube tree holds ca.key
    # (the CA private key) alongside it; both are
    # unencrypted PEM private keys, caught by the
    # existing private_key_block pattern. The
    # ("ca.key", "private_key_block") and
    # ("client.key", "private_key_block") EXPECTED
    # pairs are added with this target because no
    # other target yields those file names.
    minikube_dir = root / ".minikube"
    (minikube_dir / "profiles" / "minikube").mkdir(parents=True, exist_ok=True)
    (minikube_dir / "ca.key").write_text(
        DUMMIES["private_key_block"] + "\n"
        "-----END PRIVATE KEY-----\n",
        encoding="utf-8")
    (minikube_dir / "profiles" / "minikube" / "client.key").write_text(
        DUMMIES["private_key_block"] + "\n"
        "-----END PRIVATE KEY-----\n",
        encoding="utf-8")
    (minikube_dir / "ca.crt").write_text(
        "-----BEGIN CERTIFICATE-----\n"
        "fixture\n"
        "-----END CERTIFICATE-----\n",
        encoding="utf-8")

    # --- Semaphore CLI (semaphore):
    # ~/.sem.yaml
    # Per the official Semaphore documentation
    # (the sem-ai command line reference), the
    # token from `sem connect` / `sem-ai connect`
    # is stored in ~/.sem.yaml, shared with the
    # Semaphore CLI, with each organization held
    # as a named context in plaintext. The dummy
    # token fires the existing generic_assignment
    # pattern; the (".sem.yaml",
    # "generic_assignment") EXPECTED pair is added
    # with this target because no other target
    # yields a file named ".sem.yaml".
    (root / ".sem.yaml").write_text(
        "contexts:\n"
        "  dummy.semaphoreci.com:\n"
        "    token: " + DUMMIES["semaphore_token"] + "\n"
        "active-context: dummy.semaphoreci.com\n",
        encoding="utf-8")

    # --- Jenkins CLI (jenkins-cli):
    # ~/.jenkins.toml
    # Per the official kairyou/jenkins-cli
    # documentation (the project readme), the
    # Configuration section instructs the user to
    # create a file named `.jenkins.toml` in the
    # home directory, holding per [[jenkins]]
    # service entry a `token` value glossed as
    # "Your Jenkins API token" in plaintext. The
    # dummy token fires the existing
    # generic_assignment pattern; the
    # (".jenkins.toml", "generic_assignment")
    # EXPECTED pair is added with this target
    # because no other target yields a file named
    # ".jenkins.toml".
    (root / ".jenkins.toml").write_text(
        "[config]\n"
        "timeout = 30\n"
        "\n"
        "[[jenkins]]\n"
        "name = \"SIT\"\n"
        "url = \"https://jenkins-sit.example.com\"\n"
        "user = \"dummy-user\"\n"
        "token = \"" + DUMMIES["jenkins_cli_token"] + "\"\n",
        encoding="utf-8")

    # --- OpenFaaS faas-cli (openfaas):
    # ~/.openfaas/config.yml
    # Per the official OpenFaaS faas-cli
    # documentation (the openfaas/faas-cli readme),
    # `faas-cli login` stores basic auth credentials
    # in the default config file
    # ~/.openfaas/config.yml, and the official
    # config package documentation shows the
    # credential held as a base64 `token` value
    # (EncodeAuth of the username and password) in
    # each entry of the file's `auths` list. The
    # dummy token fires the existing
    # generic_assignment pattern; the
    # ("config.yml", "generic_assignment") EXPECTED
    # pair already exists from other targets, so no
    # new pair is added with this target.
    openfaas_dir = root / ".openfaas"
    openfaas_dir.mkdir(parents=True, exist_ok=True)
    (openfaas_dir / "config.yml").write_text(
        "auths:\n"
        "- gateway: http://127.0.0.1:8080\n"
        "  auth: basic\n"
        "  token: " + DUMMIES["openfaas_token"] + "\n",
        encoding="utf-8")

    # --- cdsapi (cdsapi): ~/.cdsapirc
    # Per the CDS API setup documentation, the cdsapi
    # client reads ~/.cdsapirc, whose `key:` line holds
    # the personal access token (legacy form
    # `<UID>:<API key>`) in cleartext.
    (root / ".cdsapirc").write_text(
        "url: https://cds.climate.copernicus.eu/api\n"
        "key: " + DUMMIES["cdsapi_key"] + "\n"
        "verify: 0\n",
        encoding="utf-8",
    )

    # --- ecmwfapi (ecmwfapi): ~/.ecmwfapirc
    # Per the ECMWF Web API documentation, the client
    # reads ~/.ecmwfapirc, a JSON object whose "key"
    # field holds the API access key in cleartext.
    (root / ".ecmwfapirc").write_text(
        "{\n"
        '    "url"   : "https://api.ecmwf.int/v1",\n'
        '    "key"   : "' + DUMMIES["ecmwfapi_key"] + '",\n'
        '    "email" : "fixture@example.com"\n'
        "}\n",
        encoding="utf-8",
    )
    # --- twurl (twurl): ~/.twurlrc
    # Per the twurl README, twurl stores access token
    # information in ~/.twurlrc, whose YAML profiles hold
    # consumer_secret, token and secret values in
    # cleartext.
    (root / ".twurlrc").write_text(
        "---\n"
        "profiles:\n"
        "  fixtureuser:\n"
        "    " + DUMMIES["twurl_consumer_key"] + ":\n"
        "      consumer_secret: " + DUMMIES["twurl_consumer_secret"] + "\n"
        "      token: " + DUMMIES["twurl_token"] + "\n"
        "      secret: " + DUMMIES["twurl_secret"] + "\n"
        "default_profile:\n"
        "- fixtureuser\n"
        "- " + DUMMIES["twurl_consumer_key"] + "\n"
        "configuration:\n"
        "  default_command: account\n",
        encoding="utf-8",
    )
    # --- cmus (cmus): ~/.config/cmus/rc
    # Per the cmus(1) manual page, the static per-user
    # configuration file is $XDG_CONFIG_HOME/cmus/rc and
    # options are held as `set <option>=<value>` lines;
    # the passwd option is the TCP/IP remote-control
    # password in cleartext.
    (root / ".config" / "cmus").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "cmus" / "rc").write_text(
        "set listen=127.0.0.1\n"
        "set passwd=" + DUMMIES["cmus_passwd"] + "\n",
        encoding="utf-8",
    )
    # --- yt-dlp (yt-dlp): ~/.config/yt-dlp/config
    # Per the yt-dlp README CONFIGURATION section, the
    # recommended per-user configuration file is
    # $XDG_CONFIG_HOME/yt-dlp/config and any command-line
    # option may be placed in it, one option per line;
    # --password is the account password in cleartext.
    (root / ".config" / "yt-dlp").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "yt-dlp" / "config").write_text(
        "--ignore-errors\n"
        "--password " + DUMMIES["ytdlp_password"] + "\n",
        encoding="utf-8",
    )
    # --- mycli (mycli): ~/.myclirc
    # Per the mycli documentation, server connections
    # can be stored as DSN aliases in the [alias_dsn]
    # section of ~/.myclirc, in the form
    # mysql://user:password@host:port/db, with the
    # password in cleartext in the URL userinfo.
    (root / ".myclirc").write_text(
        "[alias_dsn]\n"
        "fixturedb = mysql://fixture_user:" + DUMMIES["mycli_dsn_password"] + "@localhost:3306/fixturedb\n",
        encoding="utf-8",
    )
    # --- pgcli (pgcli): ~/.config/pgcli/config
    # Per the pgcli configuration documentation, server
    # connections can be stored as DSN aliases in the
    # [alias_dsn] section of ~/.config/pgcli/config, in
    # the form postgresql://user:password@host:port/db,
    # with the password in cleartext in the URL userinfo.
    pgcli_dir = root / ".config" / "pgcli"
    pgcli_dir.mkdir(parents=True, exist_ok=True)
    (pgcli_dir / "config").write_text(
        "[alias_dsn]\n"
        "fixturedb = postgresql://fixture_user:" + DUMMIES["pgcli_dsn_password"] + "@localhost:5432/fixturedb\n",
        encoding="utf-8",
    )
    # --- harlequin (harlequin): ~/.harlequin.toml
    # Per the Harlequin documentation, Harlequin searches
    # the home directory for .harlequin.toml, whose
    # [profiles.*] sections can carry a database password
    # in cleartext.
    (root / ".harlequin.toml").write_text(
        "[profiles.fixturepg]\n"
        "adapter = \"postgres\"\n"
        "password = \"" + DUMMIES["harlequin_password"] + "\"\n",
        encoding="utf-8",
    )
    # --- sq (sq): ~/.config/sq/sq.yml
    # Per the sq documentation, sq stores its main config
    # in sq.yml in its config dir (~/.config/sq on Linux),
    # and a source's location can be a database connection
    # string with a password in the URL userinfo.
    sq_dir = root / ".config" / "sq"
    sq_dir.mkdir(parents=True, exist_ok=True)
    (sq_dir / "sq.yml").write_text(
        "sources:\n"
        "    - handle: \"@fixturepg\"\n"
        "      driver: postgres\n"
        "      location: postgres://fixture_user:" + DUMMIES["sq_dsn_password"] + "@localhost:5432/fixturedb\n",
        encoding="utf-8",
    )
    # --- usql (usql): ~/.config/usql/config.yaml
    # Per the usql documentation, usql reads config.yaml
    # in ~/.config/usql on Linux, and named connections
    # can be DSN strings with a password in the URL
    # userinfo.
    usql_dir = root / ".config" / "usql"
    usql_dir.mkdir(parents=True, exist_ok=True)
    (usql_dir / "config.yaml").write_text(
        "connections:\n"
        "    fixturepg: postgres://fixture_user:" + DUMMIES["usql_dsn_password"] + "@localhost:5432/fixturedb\n",
        encoding="utf-8",
    )
    # --- meli (meli): ~/.config/meli/config.toml
    # Per meli.conf(5), meli reads config.toml in
    # ~/.config/meli, and an account's server_password
    # option holds the server password in cleartext.
    meli_dir = root / ".config" / "meli"
    meli_dir.mkdir(parents=True, exist_ok=True)
    (meli_dir / "config.toml").write_text(
        "[accounts.fixture]\n"
        "root_mailbox = \"/tmp/maildir\"\n"
        "format = \"imap\"\n"
        "server_hostname = \"imap.example.com\"\n"
        "server_username = \"fixture_user\"\n"
        "server_password = \"" + DUMMIES["meli_server_password"] + "\"\n",
        encoding="utf-8",
    )
    # --- homeassistant (homeassistant):
    # ~/.homeassistant/.storage/auth
    # Home Assistant's auth store serialises every
    # user's refresh tokens in cleartext: each
    # refresh_tokens entry holds "token" and
    # "jwt_key", both secrets.token_hex(64) values
    # (128 lowercase hex chars). The dummy values
    # fire the dedicated homeassistant_auth_token
    # pattern (count=2, token + jwt_key); the token
    # value also fires the existing
    # generic_assignment pattern (count=1,
    # probe-confirmed), so both ("auth",
    # "homeassistant_auth_token") and ("auth",
    # "generic_assignment") EXPECTED pairs are added
    # with this target (the deluge fixture already
    # yields a file named "auth" for its own pair).
    (root / ".homeassistant" / ".storage").mkdir(parents=True, exist_ok=True)
    (root / ".homeassistant" / ".storage" / "auth").write_text(
        json.dumps({
            "version": 1,
            "minor_version": 1,
            "key": "auth",
            "data": {
                "users": [{
                    "id": "fixture-user-id",
                    "name": "Fixture User",
                    "is_owner": True,
                    "is_active": True,
                }],
                "credentials": [],
                "refresh_tokens": [{
                    "id": "fixture-refresh-token-id",
                    "user_id": "fixture-user-id",
                    "client_id": "https://example.invalid/",
                    "client_name": "Fixture Browser",
                    "client_icon": None,
                    "token_type": "normal",
                    "token": DUMMIES["homeassistant_refresh_token"],
                    "jwt_key": DUMMIES["homeassistant_jwt_key"],
                    "expire_at": None,
                    "last_used_at": None,
                    "access_token_expiration": 1800,
                }],
                "access_tokens": [],
            },
        }, indent=2),
        encoding="utf-8")

    # --- prism-launcher (prism-launcher):
    # ~/.local/share/PrismLauncher/accounts.json and the
    # Flatpak ~/.var/app/org.prismlauncher.PrismLauncher/
    # data/PrismLauncher/accounts.json
    # Prism Launcher stores Microsoft (MSA) account
    # access_token / refresh_token values in plaintext
    # in accounts.json (upstream issue #4073). The dummy
    # values fire the existing generic_assignment
    # pattern (count=2, one per token, probe-confirmed);
    # a file holding only non-secret fields fires
    # nothing. The ("accounts.json",
    # "generic_assignment") EXPECTED pair is added with
    # this target because no other fixture yields a
    # file named "accounts.json".
    (root / ".local" / "share" / "PrismLauncher").mkdir(parents=True, exist_ok=True)
    (root / ".local" / "share" / "PrismLauncher" / "accounts.json").write_text(
        json.dumps({
            "accounts": [{
                "entityID": "00000000441cc123",
                "type": "MSA",
                "msa": {
                    "user_id": "00000000441cc123",
                    "access_token": DUMMIES["generic_assignment"],
                    "access_token_expires_in": 86400,
                    "refresh_token": DUMMIES["generic_assignment"],
                    "token_type": "Bearer",
                },
                "profile": {"name": "FixturePlayer", "id": "2533274790395904"},
            }],
            "activeAccountLocalId": "00000000441cc123",
        }, indent=4),
        encoding="utf-8")
    (root / ".var" / "app" / "org.prismlauncher.PrismLauncher" / "data" / "PrismLauncher").mkdir(parents=True, exist_ok=True)
    (root / ".var" / "app" / "org.prismlauncher.PrismLauncher" / "data" / "PrismLauncher" / "accounts.json").write_text(
        json.dumps({
            "accounts": [{
                "entityID": "00000000441cc123",
                "type": "MSA",
                "msa": {
                    "user_id": "00000000441cc123",
                    "access_token": DUMMIES["generic_assignment"],
                    "access_token_expires_in": 86400,
                    "refresh_token": DUMMIES["generic_assignment"],
                    "token_type": "Bearer",
                },
                "profile": {"name": "FixturePlayer", "id": "2533274790395904"},
            }],
            "activeAccountLocalId": "00000000441cc123",
        }, indent=4),
        encoding="utf-8")

    # --- shopify-cli (shopify-cli):
    # ~/.config/shopify-cli-kit-nodejs/config.json and
    # ~/.config/shopify-cli-store-nodejs/config.json
    # Shopify CLI keeps its signed-in session (access /
    # refresh tokens) in these plain-JSON `conf` stores.
    # The dummy values fire the existing
    # generic_assignment pattern (count=2, one per
    # token, probe-confirmed; the accessToken line also
    # fires the pre-existing convex_access_token
    # pattern); a file holding only non-secret fields
    # fires nothing. Both EXPECTED pairs for a file
    # named config.json already exist from earlier
    # targets, so none is added here.
    (root / ".config" / "shopify-cli-kit-nodejs").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "shopify-cli-kit-nodejs" / "config.json").write_text(
        json.dumps({
            "currentSession": {
                "accessToken": DUMMIES["generic_assignment"],
                "refreshToken": DUMMIES["generic_assignment"],
                "expiresAt": "2026-12-31T00:00:00.000Z",
                "scopes": ["read_themes", "write_themes"],
            },
            "accounts": {
                "shop": {"domain": "fixture-store.myshopify.com"},
            },
        }, indent=4),
        encoding="utf-8")
    (root / ".config" / "shopify-cli-store-nodejs").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "shopify-cli-store-nodejs" / "config.json").write_text(
        json.dumps({
            "currentSession": {
                "accessToken": DUMMIES["generic_assignment"],
                "refreshToken": DUMMIES["generic_assignment"],
                "expiresAt": "2026-12-31T00:00:00.000Z",
                "scopes": ["read_themes", "write_themes"],
            },
            "accounts": {
                "shop": {"domain": "fixture-store.myshopify.com"},
            },
        }, indent=4),
        encoding="utf-8")

    # --- chainstack (chainstack):
    # ~/.config/chainstack/config.yaml
    # The Chainstack CLI documentation states the
    # API key is stored in plaintext in this file.
    # The dummy value (nested under a context
    # mapping) fires the existing generic_assignment
    # pattern (count=1, probe-confirmed); a file
    # holding only non-secret fields fires nothing.
    # The ("config.yaml", "generic_assignment")
    # EXPECTED pair already exists from earlier
    # targets, so none is added here.
    (root / ".config" / "chainstack").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "chainstack" / "config.yaml").write_text(
        "current_context: cloud\n"
        "contexts:\n"
        "  cloud:\n"
        "    api_key: " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8")

    # --- datocms (datocms):
    # ~/.config/datocms/credentials.json
    # The DatoCMS CLI documentation states OAuth
    # credentials are saved in plaintext in this file.
    # The dummy tokens fire the existing
    # generic_assignment pattern (count=2,
    # probe-confirmed); a file holding only
    # non-secret fields fires nothing.
    (root / ".config" / "datocms").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "datocms" / "credentials.json").write_text(
        "{\n"
        "  \"access_token\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"refresh_token\": \"" + DUMMIES["generic_assignment"] + "\"\n"
        "}\n",
        encoding="utf-8")

    # --- ocm (ocm):
    # ~/.config/ocm/ocm.json
    # The ocm CLI README (openshift-online/ocm-cli)
    # states the login tokens are saved to this
    # file, and its config package defines the
    # access_token / refresh_token / client_secret /
    # password JSON fields stored there. All three
    # planted secret fields fire generic_assignment
    # (probe-confirmed count=3); a file holding only
    # non-secret fields fires nothing.
    (root / ".config" / "ocm").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "ocm" / "ocm.json").write_text(
        "{\n"
        "  \"access_token\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"refresh_token\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"client_id\": \"cloud-services\",\n"
        "  \"client_secret\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"url\": \"https://api.openshift.com\",\n"
        "  \"token_url\": \"https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token\"\n"
        "}\n",
        encoding="utf-8")

    # --- cachix (cachix):
    # ~/.config/cachix/cachix.dhall
    # Per the Cachix docs (docs.cachix.org/cli),
    # `cachix authtoken` stores the access token in
    # this file, and binaryCaches entries hold a
    # plaintext secretKey (the narinfo signing key).
    # The planted dummy authToken fires
    # generic_assignment and the dummy secretKey
    # fires the dedicated cachix_signing_key
    # pattern (count=1 each).
    (root / ".config" / "cachix").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "cachix" / "cachix.dhall").write_text(
        "{ authToken = \"" + DUMMIES["cachix_auth_token"] + "\"\n"
        ", binaryCaches = [ { name = \"mycache\"\n"
        "                   , secretKey = \"" + DUMMIES["cachix_signing_key"] + "\" } ]\n"
        "}\n",
        encoding="utf-8")

    # --- onedrive (onedrive):
    # ~/.config/onedrive/refresh_token
    # Per the OneDrive Client for Linux docs
    # (docs/install.md calls this file "the
    # application key"), the whole file is the
    # OAuth refresh token in plaintext. The
    # planted dummy token fires the dedicated
    # onedrive_refresh_token pattern (count=1);
    # a file holding only a short placeholder
    # fires nothing.
    (root / ".config" / "onedrive").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "onedrive" / "refresh_token").write_text(
        DUMMIES["onedrive_refresh_token"] + "\n",
        encoding="utf-8")

    # --- qinglong (qinglong):
    # ~/.config/qinglong/cli.json
    # The QingLong CLI README states credentials/token
    # are stored in this file as plaintext. All three
    # planted secret fields fire generic_assignment
    # (probe-confirmed count=3); a file holding only
    # non-secret fields fires nothing.
    (root / ".config" / "qinglong").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "qinglong" / "cli.json").write_text(
        "{\n"
        "  \"url\": \"https://ql.example.com\",\n"
        "  \"client_id\": \"dummy-client-id\",\n"
        "  \"client_secret\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"token\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"refresh_token\": \"" + DUMMIES["generic_assignment"] + "\"\n"
        "}\n",
        encoding="utf-8")

    # --- unixODBC user DSN file (odbc):
    # ~/.odbc.ini
    # Per odbc.ini(5), the user-specific DSN file
    # holds one [section] per DSN with key = value
    # lines; driver documentation (Vertica ODBC /
    # MySQL Connector/ODBC) names the password
    # parameter PWD (long form PASSWORD). Both
    # documented forms are planted: the PWD line
    # fires the dedicated odbc_pwd pattern
    # (count=2, one per DSN section) and the
    # PASSWORD line fires generic_assignment; a
    # DSN section without a password fires nothing.
    (root / ".odbc.ini").write_text(
        "[fixturedb]\n"
        "Driver = ODBC Driver 18 for SQL Server\n"
        "Server = tcp:fixture.example.invalid,1433\n"
        "Database = fixture\n"
        "UID = fixtureuser\n"
        "PWD = " + DUMMIES["odbc_pwd"] + "\n"
        "[fixturedb2]\n"
        "Driver = MySQL ODBC 8.0\n"
        "SERVER = fixture.example.invalid\n"
        "DATABASE = fixture\n"
        "USER = fixtureuser\n"
        "PWD=" + DUMMIES["odbc_pwd"] + "\n",
        encoding="utf-8")

    # --- s3fs (s3fs):
    # ~/.passwd-s3fs
    # Per the s3fs(1) man page (AUTHENTICATION),
    # the s3fs password file holds one credential
    # set per line as accessKeyId:secretAccessKey,
    # or bucketName:accessKeyId:secretAccessKey
    # when several sets are stored, in plaintext.
    # Both documented forms are planted: the dummy
    # access key ID fires aws_access_key_id and
    # the dummy secret access key fires the
    # dedicated s3fs_secret_access_key pattern
    # (count=2, one per line); a comment-only file
    # fires nothing.
    (root / ".passwd-s3fs").write_text(
        DUMMIES["aws_access_key_id"] + ":" + DUMMIES["s3fs_secret_access_key"] + "\n"
        "examplebucket:" + DUMMIES["aws_access_key_id"] + ":" + DUMMIES["s3fs_secret_access_key"] + "\n",
        encoding="utf-8")

    # --- pipecatcloud (pipecatcloud):
    # ~/.config/pipecatcloud/pipecatcloud.toml
    # The Pipecat Cloud CLI source (pipecatcloud
    # 1.8.0, src/pipecatcloud/cli/__init__.py)
    # defines PIPECAT_CREDENTIALS_PATH at this path
    # and its config module stores token /
    # refresh_token / token_expires_at / org at the
    # top level plus one section per organization
    # holding default_public_key /
    # default_public_key_name, as plaintext TOML.
    # The dummy token and refresh_token each fire
    # generic_assignment (probe-confirmed total
    # count=2); the dummy default_public_key fires
    # nothing (a public API key, public by design);
    # a file holding only non-secret fields fires
    # nothing.
    (root / ".config" / "pipecatcloud").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "pipecatcloud" / "pipecatcloud.toml").write_text(
        "token = \"" + DUMMIES["generic_assignment"] + "\"\n"
        "refresh_token = \"" + DUMMIES["kubelogin_refresh_token"] + "\"\n"
        "token_expires_at = 1799999999.0\n"
        "org = \"example-org\"\n"
        "\n"
        "[example-org]\n"
        "default_public_key = \"" + DUMMIES["generic_password"] + "\"\n"
        "default_public_key_name = \"example-key\"\n",
        encoding="utf-8")

    # --- e2b (e2b):
    # ~/.e2b/config.json
    # The E2B CLI source (e2b-dev/E2B,
    # packages/cli/src/user.ts) defines the user
    # config at this path with accessToken and
    # teamApiKey fields, stored in plaintext.
    # The dummy accessToken fires
    # generic_assignment (count part) and the
    # key-anchored convex_access_token; the dummy
    # teamApiKey fires e2b_api_key and
    # generic_assignment (probe-confirmed total:
    # generic_assignment=2, e2b_api_key=1,
    # convex_access_token=1); a file holding only
    # non-secret fields fires nothing.
    (root / ".e2b").mkdir(parents=True, exist_ok=True)
    (root / ".e2b" / "config.json").write_text(
        "{\n"
        "  \"email\": \"user@example.com\",\n"
        "  \"accessToken\": \"" + DUMMIES["generic_assignment"] + "\",\n"
        "  \"teamName\": \"example-team\",\n"
        "  \"teamId\": \"12345\",\n"
        "  \"teamApiKey\": \"" + DUMMIES["e2b_api_key"] + "\"\n"
        "}\n",
        encoding="utf-8")

    # --- exercism (exercism):
    # ~/.config/exercism/user.json
    # Per the official Exercism CLI documentation,
    # the config file is user.json in the config
    # directory (~/.config/exercism on Linux) and
    # its "token" field holds the user's API token
    # in plaintext. The dummy value fires the
    # existing generic_assignment pattern (count=1,
    # probe-confirmed); the "workspace" line alone
    # fires nothing. The ("user.json",
    # "generic_assignment") EXPECTED pair is added
    # with this target (the basename "user.json" is
    # already used by the legendary fixture, whose
    # pair is ("user.json", "legendary_token")).
    (root / ".config" / "exercism").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "exercism" / "user.json").write_text(
        json.dumps({
            "token": DUMMIES["generic_assignment"],
            "workspace": "/home/fixture/exercism",
        }, indent=2),
        encoding="utf-8")

    # --- webex-cli (webex-cli):
    # ~/.config/webex-cli/credentials.json
    # Per the Webex CLI README, when no OS keyring is
    # available the OAuth tokens are saved in plain
    # text to ~/.config/webex-cli/credentials.json
    # (mode 0600); the file caches the access token
    # and any rotated refresh token. The dummy values
    # fire the existing generic_assignment pattern
    # (count=2, probe-confirmed); a file holding only
    # a non-secret field fires nothing. The
    # ("credentials.json", "generic_assignment")
    # EXPECTED pair already exists from other
    # credentials.json fixtures, so none is added.
    (root / ".config" / "webex-cli").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "webex-cli" / "credentials.json").write_text(
        json.dumps({
            "access_token": DUMMIES["generic_assignment"],
            "refresh_token": DUMMIES["generic_assignment"],
            "token_type": "Bearer",
        }, indent=2),
        encoding="utf-8")

    # --- mqttx-cli (mqttx-cli):
    # ~/.mqttx-cli/config
    # Per the MQTTX CLI documentation, `mqttx init`
    # writes an INI-like configuration file to
    # $HOME/.mqttx-cli/config whose [mqtt] section
    # holds the default broker username and password
    # in plain text. The dummy password fires the
    # existing generic_assignment pattern (count=1,
    # probe-confirmed); a file holding only
    # non-secret fields fires nothing. The
    # ("config", "generic_assignment") EXPECTED pair
    # already exists from other config fixtures, so
    # none is added.
    (root / ".mqttx-cli").mkdir(parents=True, exist_ok=True)
    (root / ".mqttx-cli" / "config").write_text(
        "[default]\n"
        "output = text\n"
        "[mqtt]\n"
        "host = broker.example.com\n"
        "port = 1883\n"
        "username = admin\n"
        f"password = {DUMMIES['generic_assignment']}\n",
        encoding="utf-8")

    # --- electrum (electrum):
    # ~/.electrum/wallets/default_wallet
    # Per the Electrum FAQ, wallet files live under
    # ~/.electrum/wallets/ (default name
    # default_wallet, no extension), and a wallet
    # created without a password is plain JSON whose
    # keystore holds the seed and the master private
    # key (xprv) in plain text. The dummy values fire
    # the dedicated electrum_xprv and electrum_seed
    # patterns (count=1 each, probe-confirmed: no
    # existing pattern fires on the wallet JSON at
    # all). New EXPECTED pairs are added with this
    # target because the pairs are keyed by file name
    # and no other target pairs the name
    # "default_wallet" with these patterns.
    (root / ".electrum" / "wallets").mkdir(parents=True, exist_ok=True)
    (root / ".electrum" / "wallets" / "default_wallet").write_text(
        "{\"keystore\": {\"type\": \"bip32\", "
        f"\"xprv\": \"{DUMMIES['electrum_xprv']}\", "
        "\"xpub\": \"xpubDummyPublicKeyOnlyNoSecretValue00000000000000000000000000000000000000000000000000000000000000000000000000000\"}, "
        f"\"seed\": \"{DUMMIES['electrum_seed']}\", "
        "\"seed_type\": \"standard\", \"use_encryption\": false, "
        "\"wallet_type\": \"standard\"}\n",
        encoding="utf-8")

    # --- twitch-cli (twitch-cli):
    # ~/.config/twitch-cli/.twitch-cli.env
    # Per the official twitchdev/twitch-cli source,
    # the config file is .twitch-cli.env in the
    # application dir (~/.config/twitch-cli on
    # Linux), and `twitch configure` stores the
    # client secret there as a plain key=value line
    # (viper upper-cases the env keys). The dummy
    # value fires the dedicated twitch_cli_secret
    # pattern (count=1) and generic_assignment
    # (count=1, probe-confirmed); the CLIENTID line
    # alone fires nothing. New EXPECTED pairs are
    # added with this target because the pairs are
    # keyed by file name and no other target pairs
    # the name ".twitch-cli.env" with these
    # patterns.
    (root / ".config" / "twitch-cli").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "twitch-cli" / ".twitch-cli.env").write_text(
        "CLIENTID=Twdummyclientid000000000000x\n"
        "CLIENTSECRET=" + DUMMIES["twitch_cli_secret"] + "\n",
        encoding="utf-8")

    # --- davmail (davmail):
    # ~/.davmail.properties
    # Per the DavMail project's official FAQ page, the
    # default location for DavMail settings is a file
    # named .davmail.properties in the user home folder,
    # and the official sample davmail.properties lists
    # davmail.ssl.keystorePass as a plain key=value
    # line holding the key store password in plaintext.
    # The dummy value fires the dedicated
    # davmail_password pattern (count=1); the
    # keystorePass line alone is used here because the
    # proxyPassword line would also fire
    # generic_assignment (probe-confirmed). A new
    # EXPECTED pair is added with this target because
    # the pair is keyed by file name and no other
    # target pairs the name ".davmail.properties" with
    # this pattern.
    (root / ".davmail.properties").write_text(
        "# DavMail settings\n"
        "davmail.server=true\n"
        "davmail.mode=EWS\n"
        "davmail.url=https://exchange.example.com/EWS/Exchange.asmx\n"
        "davmail.imapPort=1143\n"
        "davmail.ssl.keystoreType=PKCS12\n"
        "davmail.ssl.keystoreFile=/home/testuser/davmail.p12\n"
        "davmail.ssl.keystorePass=" + DUMMIES["davmail_password"] + "\n",
        encoding="utf-8")

    # --- calcurse (calcurse):
    # ~/.config/calcurse/caldav/config
    # Per the official calcurse sample configuration
    # (contrib/caldav/config.sample), calcurse-caldav
    # reads its configuration from
    # $XDG_CONFIG_HOME/calcurse/caldav/config and the
    # [Auth] section holds the CalDAV password in
    # plaintext on a `Password =` line. The dummy
    # value fires the dedicated
    # calcurse_caldav_password pattern (count=1); a
    # new EXPECTED pair is added with this target
    # because the pair is keyed by file name and no
    # other target pairs the name "config" with this
    # pattern.
    calcurse_dir = root / ".config" / "calcurse" / "caldav"
    calcurse_dir.mkdir(parents=True, exist_ok=True)
    (calcurse_dir / "config").write_text(
        "[General]\n"
        "Binary = calcurse\n"
        "Hostname = cloud.example.com\n"
        "Path = /remote.php/dav/calendars/user/personal/\n"
        "AuthMethod = basic\n"
        "InsecureSSL = No\n"
        "HTTPS = Yes\n"
        "SyncFilter = cal\n"
        "DryRun = No\n"
        "Verbose = Yes\n"
        "\n"
        "[Auth]\n"
        "Username = testuser\n"
        "Password = " + DUMMIES["calcurse_caldav_password"] + "\n",
        encoding="utf-8")

    # --- gandi (gandi):
    # ~/.config/gandi/config.yaml
    # Per the gandi.cli man page, the configuration
    # file is $HOME/.config/gandi/config.yaml and
    # `gandi setup` writes the account API key (the
    # documented "api.key" variable) into it in
    # plaintext. The dummy value fires the dedicated
    # gandi_api_key pattern (count=1); a new EXPECTED
    # pair is added with this target because no other
    # target yields a file named "config.yaml" in the
    # gandi directory (the pair is keyed by file name).
    gandi_dir = root / ".config" / "gandi"
    gandi_dir.mkdir(parents=True, exist_ok=True)
    (gandi_dir / "config.yaml").write_text(
        "api:\n"
        "    host: https://api.gandi.net/xmlrpc/\n"
        "    key: " + DUMMIES["gandi_api_key"] + "\n"
        "defaults:\n"
        "    domain: example.com\n",
        encoding="utf-8")

    # --- pimsync (pimsync):
    # ~/.config/pimsync/pimsync.conf
    # Per the pimsync Usage documentation, the
    # default configuration file is
    # ~/.config/pimsync/pimsync.conf, and a caldav
    # storage block holds the server password in
    # plaintext as a bare `password <value>`
    # directive. The dummy value fires the dedicated
    # pimsync_password pattern (count=1) plus the
    # four pre-existing mail-line patterns
    # (msmtp_password / mpop_password /
    # fetchmail_password / sitecopy_password, the
    # same cross-fire the senpai target records);
    # new EXPECTED pairs for all five patterns are
    # added with this target because no other target
    # yields a file named "pimsync.conf".
    pimsync_dir = root / ".config" / "pimsync"
    pimsync_dir.mkdir(parents=True, exist_ok=True)
    (pimsync_dir / "pimsync.conf").write_text(
        "status_path ~/.local/state/pimsync/status/\n"
        "\n"
        "storage calendars_remote {\n"
        "    type caldav\n"
        "    url https://caldav.example.com/\n"
        "    username hugo@example.com\n"
        "    password " + DUMMIES["pimsync_password"] + "\n"
        "}\n"
        "storage calendars_local {\n"
        "    type vdir/icalendar\n"
        "    path ~/calendars/\n"
        "}\n"
        "pair calendars {\n"
        "    storage_a calendars_local\n"
        "    storage_b calendars_remote\n"
        "    collections all\n"
        "}\n",
        encoding="utf-8")

    # --- ncspot (ncspot):
    # ~/.cache/ncspot/librespot/credentials.json
    # Per the ncspot documentation, the credentials
    # are stored in librespot/credentials.json in the
    # user's cache directory; the librespot Credentials
    # record holds the reusable login blob as base64
    # under the JSON key "auth_data". The dummy value
    # fires only the dedicated ncspot_auth_data pattern
    # (count=1); a new EXPECTED pair
    # ("credentials.json", "ncspot_auth_data") is
    # added with this target because no other target
    # yields a file named "credentials.json" with that
    # pattern.
    ncspot_dir = root / ".cache" / "ncspot" / "librespot"
    ncspot_dir.mkdir(parents=True, exist_ok=True)
    (ncspot_dir / "credentials.json").write_text(
        "{\"username\": \"fixture\", \"auth_type\": 1, "
        "\"auth_data\": \"" + DUMMIES["ncspot_auth_data"] + "\"}",
        encoding="utf-8")

    # --- nicotine (nicotine):
    # ~/.config/nicotine/config
    # Per nicotine(1), the configuration file is
    # ~/.config/nicotine/config; its [server] section
    # holds the Soulseek credentials as login / passw
    # in plaintext. The dummy value fires only the
    # dedicated nicotine_password pattern (count=1);
    # a new EXPECTED pair ("config",
    # "nicotine_password") is added -- note the pair
    # key is the file name "config", shared with other
    # targets' files of the same name but distinguished
    # by the pattern name.
    nicotine_dir = root / ".config" / "nicotine"
    nicotine_dir.mkdir(parents=True, exist_ok=True)
    (nicotine_dir / "config").write_text(
        "[server]\n"
        "login = fixture\n"
        "passw = " + DUMMIES["nicotine_password"] + "\n",
        encoding="utf-8")

    # --- catgirl (catgirl):
    # ~/.config/catgirl/<name>
    # Per catgirl(1), config files live in
    # ~/.config/catgirl, each option on a line with
    # an optional `=`; the pass option holds the
    # server password and sasl-plain holds
    # user:pass, both in plaintext. The dummy values
    # fire only the dedicated catgirl_password
    # pattern (count=2: one pass line and one
    # sasl-plain line); a new EXPECTED pair
    # ("libera", "catgirl_password") is added.
    catgirl_dir = root / ".config" / "catgirl"
    catgirl_dir.mkdir(parents=True, exist_ok=True)
    (catgirl_dir / "libera").write_text(
        "host = irc.libera.chat\n"
        "nick = fixture\n"
        "pass = " + DUMMIES["catgirl_password"] + "\n"
        "sasl-plain = fixture:" + DUMMIES["catgirl_sasl_password"] + "\n",
        encoding="utf-8")

    # --- senpai (senpai): ~/.config/senpai/senpai.scfg
    # Per senpai(5), senpai reads senpai.scfg in
    # ~/.config/senpai, and the password directive
    # holds the SASL password in cleartext.
    senpai_dir = root / ".config" / "senpai"
    senpai_dir.mkdir(parents=True, exist_ok=True)
    (senpai_dir / "senpai.scfg").write_text(
        "address irc.libera.chat\n"
        "nickname fixture\n"
        "password " + DUMMIES["senpai_password"] + "\n",
        encoding="utf-8",
    )
    # --- bip (bip): ~/.bip/bip.conf
    # Per bip.conf(5), the configuration file is
    # ~/.bip/bip.conf and the connection
    # sub-section's password option holds the
    # IRC server password as a quoted string.
    bip_dir = root / ".bip"
    bip_dir.mkdir(parents=True, exist_ok=True)
    (bip_dir / "bip.conf").write_text(
        "user {\n"
        "    name = \"fixture\";\n"
        "    connection {\n"
        "        name = \"fixture\";\n"
        "        password = \"" + DUMMIES["bip_password"] + "\";\n"
        "    };\n"
        "};\n",
        encoding="utf-8",
    )
    # --- Pan (pan): ~/.pan2/servers.xml
    # Per pan(1), PAN_HOME defaults to ~/.pan2
    # and servers.xml holds the server password
    # in a <password> element in cleartext.
    pan_dir = root / ".pan2"
    pan_dir.mkdir(parents=True, exist_ok=True)
    (pan_dir / "servers.xml").write_text(
        "<server><username>fixture</username><password>"
        + DUMMIES["pan_password"] + "</password></server>\n",
        encoding="utf-8",
    )
    # --- tin (tin): ~/.newsauth
    # Per the tin documentation, tin reads
    # ~/.newsauth, whose lines hold the NNTP
    # password in cleartext as the second field.
    (root / ".newsauth").write_text(
        "news.example.com " + DUMMIES["tin_password"] + " fixture\n",
        encoding="utf-8",
    )
    # --- sylpheed (sylpheed): ~/.sylpheed-2.0/accountrc
    # Per the Sylpheed FAQ, Sylpheed creates its
    # configuration files under ~/.sylpheed-2.0/ and
    # accountrc holds the account settings; the
    # password is stored in plaintext there.
    (root / ".sylpheed-2.0").mkdir(parents=True, exist_ok=True)
    (root / ".sylpheed-2.0" / "accountrc").write_text(
        "password=" + DUMMIES["sylpheed_password"] + "\n",
        encoding="utf-8",
    )
    # --- slrn (slrn): ~/.slrnrc
    # Per the slrn reference manual, slrn reads
    # ~/.slrnrc, and the nnrpaccess command holds
    # the NNTP password in cleartext.
    (root / ".slrnrc").write_text(
        "nnrpaccess news.example.com fixture " + DUMMIES["slrn_password"] + "\n",
        encoding="utf-8",
    )
    httpie_sessions = root / ".config" / "httpie" / "sessions"
    httpie_with_auth = httpie_sessions / "api.example.com" / "session.json"
    httpie_with_auth.parent.mkdir(parents=True, exist_ok=True)
    httpie_with_auth.write_text(json.dumps({
        "headers": {"Authorization": DUMMIES["httpie_session_authorization"]},
    }), encoding="utf-8")
    httpie_without_auth = httpie_sessions / "public.example.com" / "session.json"
    httpie_without_auth.parent.mkdir(parents=True, exist_ok=True)
    httpie_without_auth.write_text(json.dumps({
        "headers": {"Accept": "application/json"},
    }), encoding="utf-8")
    xh_session = root / ".config" / "xh" / "sessions" / "api.example.com_443" / "named.json"
    xh_session.parent.mkdir(parents=True, exist_ok=True)
    xh_session.write_text(json.dumps({
        "auth": {"type": "bearer", "raw_auth": DUMMIES["xh_session_auth"]},
        "headers": [{"name": "authorization", "value": DUMMIES["xh_session_authorization"]}],
        "cookies": [{"name": "session", "value": DUMMIES["xh_session_cookie"]}],
    }), encoding="utf-8")
    cloudflared = root / ".cloudflared"
    cloudflared.mkdir()
    (cloudflared / "fixture-tunnel.json").write_text(json.dumps({
        "AccountTag": "fixture-account",
        "TunnelID": "fixture-tunnel",
        "TunnelSecret": DUMMIES["cloudflared_tunnel_secret"],
    }), encoding="utf-8")

    remmina = root / ".local" / "share" / "remmina"
    remmina.mkdir(parents=True, exist_ok=True)
    (remmina / "fixture.remmina").write_text(
        "[remmina]\npassword=" + DUMMIES["remmina_password"] + "\n", encoding="utf-8"
    )
    (remmina / "empty.remmina").write_text("[remmina]\npassword=\n", encoding="utf-8")

    dbeaver = root / ".local" / "share" / "DBeaverData" / "workspace6" / "fixture" / ".dbeaver"
    dbeaver.mkdir(parents=True, exist_ok=True)
    (dbeaver / "credentials-config.json").write_bytes(DUMMIES["dbeaver_blob"].encode())
    (dbeaver / "data-sources.json").write_text(json.dumps({
        "folders": {},
        "connections": {
            "fixture-saved": {
                "provider": "postgresql", "driver": "postgres-jdbc",
                "name": "fixture-saved-connection", "save-password": True,
                "configuration": {"host": "fixture.invalid", "port": "5432",
                                  "database": "fixturedb", "user": "fixtureuser"},
            },
            "fixture-unsaved": {
                "provider": "postgresql", "driver": "postgres-jdbc",
                "name": "fixture-unsaved-connection", "save-password": False,
                "configuration": {"host": "fixture.invalid", "port": "5432",
                                  "database": "fixturedb", "user": "fixtureuser"},
            },
        },
    }), encoding="utf-8")

    # --- sentinelhub (sentinelhub): ~/.config/sentinelhub/config.toml
    # Per the sentinelhub-py configuration documentation,
    # the client reads ~/.config/sentinelhub/config.toml,
    # whose profile sections hold sh_client_secret in
    # cleartext.
    (root / ".config" / "sentinelhub").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "sentinelhub" / "config.toml").write_text(
        "[default-profile]\n"
        'sh_client_id = "fixture-client-id"\n'
        'sh_client_secret = "' + DUMMIES["sentinelhub_client_secret"] + '"\n',
        encoding="utf-8",
    )
    # --- mpd (mpd): ~/.config/mpd/mpd.conf
    # Per mpd.conf(5), the per-user config file holds
    # the access password in the form
    # password "PASS@read,add,control,admin".
    (root / ".config" / "mpd").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "mpd" / "mpd.conf").write_text(
        'music_directory "~/music"\n'
        'password "' + DUMMIES["mpd_password"] + '@read,add,control,admin"\n',
        encoding="utf-8",
    )
    # --- ncmpc (ncmpc): ~/.config/ncmpc/config
    # Per the ncmpc(1) manual page, ncmpc reads
    # $XDG_CONFIG_HOME/ncmpc/config and the password
    # option holds the MPD password in cleartext.
    (root / ".config" / "ncmpc").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "ncmpc" / "config").write_text(
        "host = localhost\n"
        "password = " + DUMMIES["ncmpc_password"] + "\n",
        encoding="utf-8",
    )
    # --- ncmpcpp (ncmpcpp): ~/.config/ncmpcpp/config
    # Per the ncmpcpp(1) manual page, ncmpcpp reads
    # $XDG_CONFIG_HOME/ncmpcpp/config and ~/.ncmpcpp/config,
    # and mpd_password holds the MPD password in cleartext.
    (root / ".config" / "ncmpcpp").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "ncmpcpp" / "config").write_text(
        "mpd_host = localhost\n"
        "mpd_password = \"" + DUMMIES["ncmpcpp_mpd_password"] + "\"\n",
        encoding="utf-8",
    )
    # --- pianobar (pianobar): ~/.config/pianobar/config
    # Per the pianobar(1) manual page, the per-user config
    # is $XDG_CONFIG_HOME/pianobar/config and the password
    # option holds the pandora.com password in plain text.
    (root / ".config" / "pianobar").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "pianobar" / "config").write_text(
        "user = dummy@example.com\n"
"password = " + DUMMIES["pianobar_password"] + "\n",
        encoding="utf-8",
    )
    # --- vdirsyncer (vdirsyncer): ~/.config/vdirsyncer/config
    # Per the vdirsyncer documentation, the XDG config
    # location is ~/.config/vdirsyncer/config and storage
    # sections carry the password in plain text.
    vdirsyncer_dir = root / ".config" / "vdirsyncer"
    vdirsyncer_dir.mkdir(parents=True, exist_ok=True)
    (vdirsyncer_dir / "config").write_text(
        '[storage remote]\ntype = "caldav"\nurl = "https://example.com/dav/"\n'
        'username = "dummy"\npassword = "'
        + DUMMIES["vdirsyncer_password"] + '"\n',
        encoding="utf-8",
    )
    # --- curlrc (curlrc): ~/.curlrc
    # Per curl(1), curl reads $HOME/.curlrc as its
    # default config file and the user option holds
    # <user:password> in plain text.
    (root / ".curlrc").write_text(
        'user = "dummyuser:'
        + DUMMIES["curlrc_password"] + '"\n',
        encoding="utf-8",
    )
    # --- taskwarrior (taskwarrior): ~/.taskrc
    # Per taskrc(5), Taskwarrior reads $HOME/.taskrc and
    # taskd.credentials holds org/user/key in plain text.
    (root / ".taskrc").write_text(
        'taskd.credentials=dummyorg/dummyuser/'
        + DUMMIES["taskd_credentials_key"] + '\n',
        encoding="utf-8",
    )
    # --- poezio (poezio): ~/.config/poezio/poezio.cfg
    # Per the poezio(1) man page, the default config
    # location is ~/.config/poezio/poezio.cfg and the
    # shipped default config carries the password in
    # plain text as a bare assignment.
    poezio_dir = root / ".config" / "poezio"
    poezio_dir.mkdir(parents=True, exist_ok=True)
    (poezio_dir / "poezio.cfg").write_text(
        '[Poezio]\njid = dummy@example.com\npassword = '
        + DUMMIES["poezio_password"] + '\n',
        encoding="utf-8",
    )
    # --- fdm (fdm): ~/.fdm.conf
    # Per fdm(1), the default per-user config is
    # ~/.fdm.conf, and fdm.conf(5) account definitions
    # carry the mail password as pass "secret".
    (root / ".fdm.conf").write_text(
        'account "work" imaps server "mail.example.com" user "dummy" pass "'
        + DUMMIES["fdm_password"] + '" folder "INBOX"\n',
        encoding="utf-8",
    )
    # --- sublime-music (sublime-music): ~/.config/sublime-music/config.json
    # Per the sublime-music(1) manual page, the config
    # file defaults to ~/.config/sublime-music/config.json,
    # and secrets are stored as ["plaintext", value] lists
    # when no system keyring is used.
    (root / ".config" / "sublime-music").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "sublime-music" / "config.json").write_text(
        '{\n'
        '  "adapter_config": {\n'
        '    "subsonic": {\n'
        '      "password": ["plaintext", "' + DUMMIES["sublime_music_plaintext_secret"] + '"]\n'
        '    }\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    # --- mopidy (mopidy): ~/.config/mopidy/mopidy.conf
    # Per the Mopidy configuration documentation, the
    # per-user config file holds extension credentials
    # such as the [spotify] password in cleartext.
    (root / ".config" / "mopidy").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "mopidy" / "mopidy.conf").write_text(
        "[spotify]\n"
        "enabled = true\n"
        "username = fixtureuser\n"
        "password = " + DUMMIES["mopidy_password"] + "\n"
        "bitrate = 320\n",
        encoding="utf-8",
    )
    # --- mongosh (mongosh): ~/.mongodb/mongosh/mongosh_repl_history
    # Per MongoDB's official mongosh documentation,
    # the shell persists typed commands verbatim to
    # ~/.mongodb/mongosh/mongosh_repl_history, so a
    # Mongo("mongodb://user:password@host") line
    # leaves the password in plaintext there.
    (root / ".mongodb" / "mongosh").mkdir(parents=True, exist_ok=True)
    (root / ".mongodb" / "mongosh" / "mongosh_repl_history").write_text(
        'Mongo("mongodb://tracefixture:'
        + DUMMIES["mongosh_uri_password"]
        + '@db.example.invalid:27017/app")\n',
        encoding="utf-8",
    )
    # --- dbshell-history (dbshell-history): ~/.dbshell
    # Per MongoDB's mongo shell documentation,
    # command history for the legacy mongo shell is
    # stored in ~/.dbshell, so a
    # Mongo("mongodb://user:password@host") line
    # leaves the password in plaintext there.
    (root / ".dbshell").write_text(
        'Mongo("mongodb://tracefixture:'
        + DUMMIES["dbshell_uri_password"]
        + '@db.example.invalid:27017/app")\n',
        encoding="utf-8",
    )
    # --- flink-sql-history (flink-sql-history): ~/.flink-sql-history
    # Per the Apache Flink SQL Client documentation,
    # the command history is auto-generated under the
    # user's home directory as .flink-sql-history, so
    # a CREATE TABLE ... WITH ('password' = '...')
    # line leaves the connector password in plaintext
    # there.
    (root / ".flink-sql-history").write_text(
        "CREATE TABLE t (id INT) WITH ('connector' = 'jdbc', "
        "'url' = 'jdbc:postgresql://db.example.invalid:5432/app', "
        "'username' = 'fixtureuser', 'password' = '"
        + DUMMIES["flink_sql_history_password"]
        + "');\n",
        encoding="utf-8",
    )
    # --- impala-history (impala-history): ~/.impalahistory
    # Per the Apache Impala Shell Command Reference,
    # the cross-session command history is stored in
    # ~/.impalahistory, so a CREATE EXTERNAL TABLE
    # ... STORED BY JDBC TBLPROPERTIES line carrying
    # a jdbc.password leaves that password in
    # plaintext there.
    (root / ".impalahistory").write_text(
        "CREATE EXTERNAL TABLE t (id INT) STORED BY JDBC "
        "TBLPROPERTIES ('database.type' = 'POSTGRESQL', "
        "'jdbc.url' = 'jdbc:postgresql://db.example.invalid:5432/app', "
        "'jdbc.user' = 'fixtureuser', 'jdbc.password' = '"
        + DUMMIES["impala_history_password"]
        + "');\n",
        encoding="utf-8",
    )
    # --- jboss-cli-history (jboss-cli-history): ~/.jboss-cli-history
    # Per the WildFly documentation, CLI command
    # history is enabled by default and preserved
    # between sessions in ~/.jboss-cli-history, so a
    # data-source add command carrying a --password
    # argument leaves that password in plaintext
    # there.
    (root / ".jboss-cli-history").write_text(
        "data-source add --name=ExampleDS "
        "--jndi-name=java:jboss/datasources/ExampleDS "
        "--driver-name=h2 "
        "--connection-url=jdbc:h2:mem:test "
        "--user-name=fixtureuser --password="
        + DUMMIES["jboss_cli_history_password"]
        + "\n",
        encoding="utf-8",
    )
    # --- ksh-history (ksh-history): ~/.sh_history
    # Per the Korn Shell documentation, ksh saves
    # entered commands to the file named by HISTFILE,
    # defaulting to ~/.sh_history when HISTFILE is
    # not set, so a password assignment typed at the
    # prompt leaves that password in plaintext there.
    (root / ".sh_history").write_text(
        "DB_PASSWORD="
        + DUMMIES["ksh_history_password"]
        + "\n",
        encoding="utf-8",
    )
    # --- cbq-history (cbq-history): ~/.cbq_history
    # Per the Couchbase cbq shell documentation, cbq
    # stores all commands executed in a session in
    # its history file, defaulting to ~/.cbq_history,
    # so a CREATE USER ... WITH PASSWORD statement
    # leaves that password in plaintext there.
    (root / ".cbq_history").write_text(
        "CREATE USER fixtureuser WITH PASSWORD '"
        + DUMMIES["cbq_history_password"]
        + "'\n",
        encoding="utf-8",
    )
    # --- rabbitmqadmin (rabbitmqadmin): ~/.rabbitmqadmin.conf
    # Per the RabbitMQ management CLI documentation,
    # rabbitmqadmin reads node connection settings
    # from ~/.rabbitmqadmin.conf by default, and a
    # node section can carry a plaintext password.
    (root / ".rabbitmqadmin.conf").write_text(
        "[host_normal]\n"
        "hostname = localhost\n"
        "port = 15672\n"
        "username = fixtureuser\n"
        "password = "
        + DUMMIES["rabbitmqadmin_password"]
        + "\n"
        "vhost = /\n",
        encoding="utf-8",
    )
    # --- bpython-history (bpython-history): ~/.pythonhist
    # Per the bpython-config(5) man page, bpython's
    # hist_file option defaults to ~/.pythonhist and
    # entered lines are stored verbatim, so a
    # connection string or an API key assignment
    # typed at the bpython prompt leaves the
    # credential in plaintext there.
    (root / ".pythonhist").write_text(
        "conn = psycopg2.connect('postgres://tracefixture:"
        + DUMMIES["bpython_history_uri_password"]
        + "@db.example.invalid:5432/app')\n"
        "API_KEY = '"
        + DUMMIES["bpython_history_api_key"]
        + "'\n"
        "print(42)\n",
        encoding="utf-8",
    )
    # --- ptpython-history (ptpython-history): ~/.local/share/ptpython/history and ~/.ptpython/history
    # Per the ptpython source (run_ptpython.py,
    # get_config_and_history_file), the history file
    # defaults to history inside the appdirs user data
    # dir (~/.local/share/ptpython/history on Linux),
    # with the legacy ~/.ptpython/history used when it
    # exists; entered lines are stored verbatim, so a
    # connection string or an API key assignment typed
    # at the ptpython prompt leaves the credential in
    # plaintext there.
    (root / ".local" / "share" / "ptpython").mkdir(parents=True, exist_ok=True)
    (root / ".local" / "share" / "ptpython" / "history").write_text(
        "conn = psycopg2.connect('postgres://tracefixture:"
        + DUMMIES["ptpython_history_uri_password"]
        + "@db.example.invalid:5432/app')\n"
        "API_KEY = '"
        + DUMMIES["ptpython_history_api_key"]
        + "'\n"
        "print(42)\n",
        encoding="utf-8",
    )
    (root / ".ptpython").mkdir(parents=True, exist_ok=True)
    (root / ".ptpython" / "history").write_text(
        "conn = psycopg2.connect('postgres://tracefixture:"
        + DUMMIES["ptpython_history_uri_password"]
        + "@db.example.invalid:5432/app')\n"
        "API_KEY = '"
        + DUMMIES["ptpython_history_api_key"]
        + "'\n"
        "print(42)\n",
        encoding="utf-8",
    )
    # --- python-history (python-history): ~/.python_history
    # Per the Python site/readline documentation,
    # the interactive interpreter saves its history
    # to ~/.python_history by default and lines are
    # stored verbatim, so a connection string or an
    # API key assignment typed at the REPL leaves
    # the credential in plaintext there.
    (root / ".python_history").write_text(
        "conn = psycopg2.connect('postgres://tracefixture:"
        + DUMMIES["python_history_uri_password"]
        + "@db.example.invalid:5432/app')\n"
        "API_KEY = '"
        + DUMMIES["python_history_api_key"]
        + "'\n"
        "print(42)\n",
        encoding="utf-8",
    )
    # --- node-history (node-history): ~/.node_repl_history
    # Per the Node.js REPL documentation, the REPL
    # persists history by default to
    # ~/.node_repl_history with inputs stored
    # verbatim, so a connection string or an API key
    # assignment typed at the REPL leaves the
    # credential in plaintext there.
    (root / ".node_repl_history").write_text(
        "const conn = 'postgres://tracefixture:"
        + DUMMIES["node_history_uri_password"]
        + "@db.example.invalid:5432/app'\n"
        "const API_KEY = '"
        + DUMMIES["node_history_api_key"]
        + "'\n"
        "1 + 1\n",
        encoding="utf-8",
    )
    # --- bun-repl-history (bun-repl-history): ~/.bun_repl_history
    # Per the Bun REPL documentation, the REPL
    # automatically saves history to
    # ~/.bun_repl_history with entered lines stored
    # verbatim, so a connection string or an API key
    # assignment typed at the Bun prompt leaves the
    # credential in plaintext there.
    (root / ".bun_repl_history").write_text(
        "const conn = new URL('postgres://tracefixture:"
        + DUMMIES["bun_repl_history_uri_password"]
        + "@db.example.invalid:5432/app')\n"
        "const API_KEY = '"
        + DUMMIES["bun_repl_history_api_key"]
        + "'\n"
        "1 + 1\n",
        encoding="utf-8",
    )
    # --- deno-repl-history (deno-repl-history): deno_history.txt under DENO_DIR
    # Per the Deno documentation, the REPL stores
    # history by default in deno_history.txt inside
    # DENO_DIR (~/.cache/deno on Linux,
    # ~/Library/Caches/deno on macOS,
    # %LOCALAPPDATA%/deno on Windows) with entered
    # lines stored verbatim, so a connection string
    # or an API key assignment typed at the Deno
    # prompt leaves the credential in plaintext
    # there.
    _deno_body = (
        "const conn = new URL('postgres://tracefixture:"
        + DUMMIES["deno_repl_history_uri_password"]
        + "@db.example.invalid:5432/app')\n"
        "const API_KEY = '"
        + DUMMIES["deno_repl_history_api_key"]
        + "'\n"
        "1 + 1\n"
    )
    for _deno_dir in (
        root / ".cache" / "deno",
        root / "Library" / "Caches" / "deno",
        root / "AppData" / "Local" / "deno",
    ):
        _deno_dir.mkdir(parents=True, exist_ok=True)
        (_deno_dir / "deno_history.txt").write_text(_deno_body, encoding="utf-8")
    # --- lldb-history (lldb-history): ~/.lldb/lldb-history
    # Per the LLDB source (Editline.cpp), LLDB
    # saves its command history to
    # ~/.lldb/lldb-history with entered lines
    # stored verbatim, so a connection string or
    # an API key assignment typed as an expr line
    # in an LLDB session leaves the credential in
    # plaintext there.
    _lldb_dir = root / ".lldb"
    _lldb_dir.mkdir(parents=True, exist_ok=True)
    (_lldb_dir / "lldb-history").write_text(
        'expr char *conn = "mysql://tracefixture:'
        + DUMMIES["lldb_history_uri_password"]
        + '@db.example.invalid:3306/app"\n'
        'expr char *API_KEY = "'
        + DUMMIES["lldb_history_api_key"]
        + '"\n'
        "breakpoint set --name main\n",
        encoding="utf-8",
    )
    # --- ammonite-history (ammonite-history): ~/.ammonite/history
    # Per the Ammonite source (Storage.Folder),
    # the REPL persists its full history to
    # ~/.ammonite/history as a JSON array of the
    # entered lines, so a connection string or an
    # API key assignment typed in a session leaves
    # the credential in plaintext there.
    _ammonite_dir = root / ".ammonite"
    _ammonite_dir.mkdir(parents=True, exist_ok=True)
    (_ammonite_dir / "history").write_text(
        json.dumps([
            'val conn = "mysql://tracefixture:'
            + DUMMIES["ammonite_history_uri_password"]
            + '@db.example.invalid:3306/app"',
            'val API_KEY = "'
            + DUMMIES["ammonite_history_api_key"]
            + '"',
            "val x = 1 + 1",
        ]) + "\n",
        encoding="utf-8",
    )
    # --- psysh-history (psysh-history): ~/.config/psysh/psysh_history
    # Per the PsySH source (Configuration.php
    # getHistoryFile and ConfigPaths.php), the
    # history file defaults to psysh_history in
    # the shell's config dir (~/.config/psysh or
    # ~/.psysh) and entered lines are stored
    # verbatim, so a connection string or an API
    # key assignment typed in a session leaves
    # the credential in plaintext there.
    _psysh_dir = root / ".config" / "psysh"
    _psysh_dir.mkdir(parents=True, exist_ok=True)
    (_psysh_dir / "psysh_history").write_text(
        '$dsn = "mysql://tracefixture:'
        + DUMMIES["psysh_history_uri_password"]
        + '@db.example.invalid:3306/app";\n'
        '$API_KEY = "'
        + DUMMIES["psysh_history_api_key"]
        + '";\n'
        "$x = 1 + 1;\n",
        encoding="utf-8",
    )
    # --- atuin-history (atuin-history): ~/.local/share/atuin/history.db
    # Per the Atuin documentation (docs.atuin.sh,
    # Configuration), the shell history database
    # defaults to history.db in the Atuin data
    # directory (~/.local/share/atuin) and records
    # every reported command with the command text
    # stored as typed in the local SQLite database,
    # so a connection string or an API key
    # assignment typed at the prompt leaves the
    # credential in plaintext there. The fixture
    # writes a SQLite-shaped blob (header plus the
    # command strings, as the database pages hold
    # them).
    _atuin_dir = root / ".local" / "share" / "atuin"
    _atuin_dir.mkdir(parents=True, exist_ok=True)
    (_atuin_dir / "history.db").write_bytes(
        b"SQLite format 3\x00"
        + b"\x00" * 64
        + (
            "psql postgres://tracefixture:"
            + DUMMIES["atuin_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            "export OPENAI_API_KEY="
            + DUMMIES["atuin_history_api_key"]
            + "\n"
            "ls -la ~/workspace\n"
        ).encode("utf-8")
    )
    # --- mcfly-history (mcfly-history): ~/.local/share/mcfly/history.db
    # Per the McFly README (Database Location),
    # the SQLite history database lives at
    # $XDG_DATA_DIR/mcfly/history.db (default
    # ~/.local/share/mcfly/history.db) and records
    # every executed command with the command text
    # stored as typed, so a connection string or
    # an API key assignment typed at the prompt
    # leaves the credential in plaintext there.
    # The fixture writes a SQLite-shaped blob
    # (header plus the command strings, as the
    # database pages hold them). The expected
    # (history.db, ...) pairs already exist in
    # EXPECTED via the atuin-history fixture, so
    # no new pair is added here; the dedicated
    # --only mcfly-history test carries the
    # mutation check for this target.
    _mcfly_dir = root / ".local" / "share" / "mcfly"
    _mcfly_dir.mkdir(parents=True, exist_ok=True)
    (_mcfly_dir / "history.db").write_bytes(
        b"SQLite format 3\x00"
        + b"\x00" * 64
        + (
            "psql postgres://tracefixture:"
            + DUMMIES["mcfly_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            "export OPENAI_API_KEY="
            + DUMMIES["mcfly_history_api_key"]
            + "\n"
            "ls -la ~/workspace\n"
        ).encode("utf-8")
    )
    # --- swipl-history (swipl-history): ~/.config/swi-prolog/dir-history/*
    # Per SWI-Prolog's library(prolog_history),
    # the per-directory history files live in the
    # dir-history directory below user_app_config
    # (~/.config/swi-prolog on Linux), one file per
    # working directory named by the base32 encoding
    # of the directory path, holding the queries as
    # typed, so a connection string or an API key
    # assignment in a query leaves the credential
    # in plaintext there.
    _swipl_dir = root / ".config" / "swi-prolog" / "dir-history"
    _swipl_dir.mkdir(parents=True, exist_ok=True)
    (_swipl_dir / "NBSWY3DPEB3W64TDFQ").write_bytes(
        (
            "psql postgres://tracefixture:"
            + DUMMIES["swipl_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            "export OPENAI_API_KEY="
            + DUMMIES["swipl_history_api_key"]
            + "\n"
            "member(X, [a,b,c]), writeln(X).\n"
        ).encode("utf-8")
    )
    # --- erlang-history (erlang-history): ~/.cache/erlang-history/*
    # Per the Erlang/OTP kernel documentation, when
    # shell_history is enabled the shell history is
    # logged to the directory returned by
    # filename:basedir(user_cache, "erlang-history")
    # (~/.cache/erlang-history on Linux), in rotating
    # log files named erlang-shell-log.<n> holding the
    # entered lines as typed, so a connection string
    # or an API key assignment typed at the prompt
    # leaves the credential in plaintext there.
    _erlang_dir = root / ".cache" / "erlang-history"
    _erlang_dir.mkdir(parents=True, exist_ok=True)
    (_erlang_dir / "erlang-shell-log.1").write_bytes(
        (
            "psql postgres://tracefixture:"
            + DUMMIES["erlang_history_uri_password"]
            + "@db.example.invalid:5432/app\n"
            "export OPENAI_API_KEY="
            + DUMMIES["erlang_history_api_key"]
            + "\n"
            "lists:reverse([1,2,3]).\n"
        ).encode("utf-8")
    )
    # --- racket-history (racket-history): ~/.config/racket/racket-prefs.rktd
    # Per the Racket Readline documentation, the
    # Readline history is stored across invocations in
    # Racket's preferences file (racket-prefs.rktd in
    # the preferences directory, ~/.config/racket on
    # Unix), which holds the entered lines as plain
    # strings in a symbol-keyed association list, so a
    # connection string or an API key assignment typed
    # at the prompt leaves the credential in plaintext
    # there.
    _racket_dir = root / ".config" / "racket"
    _racket_dir.mkdir(parents=True, exist_ok=True)
    _bs = chr(92)
    _q = chr(34)
    _racket_text = (
        "((readline:history\n"
        + "  (" + _q + "(define conn " + _bs + _q + "postgres://tracefixture:"
        + DUMMIES["racket_history_uri_password"]
        + "@db.example.invalid:5432/app" + _bs + _q + ")" + _q + "\n"
        + "   " + _q + _bs + _q + "export OPENAI_API_KEY=" + DUMMIES["racket_history_api_key"]
        + _bs + _q + _q + "\n"
        + "   " + _q + "(list->string (reverse (string->list " + _bs + _q + "abc" + _bs + _q + ")))" + _q + "))\n"
    )
    (_racket_dir / "racket-prefs.rktd").write_text(_racket_text, encoding="utf-8")
    # --- chez-history (chez-history): ~/.chezscheme_history
    # Per the Chez Scheme User's Guide and the
    # scheme(1) manual page, the expression editor's
    # history is saved across sessions by default in
    # $HOME/.chezscheme_history, exactly as entered,
    # so a connection string or an API key assignment
    # typed at the prompt leaves the credential in
    # plaintext there.
    _hist = root / ".chezscheme_history"
    _hist.write_text(
        '(define conn "postgres://tracefixture:'
        + DUMMIES["chez_history_uri_password"]
        + '@db.example.invalid:5432/app")\n'
        '(system "OPENAI_API_KEY='
        + DUMMIES["chez_history_api_key"]
        + ' ./run-tests")\n'
        '(reverse (string->list "abc"))\n',
        encoding="utf-8",
    )
    # --- pry-xdg-history (pry-xdg-history):
    # ~/.local/share/pry/pry_history
    # Per the Pry source (pry/pry,
    # lib/pry/history.rb), when ~/.pry_history does
    # not already exist the default history file is
    # the XDG location ~/.local/share/pry/pry_history,
    # so a connection string or an API key assignment
    # typed at the Pry prompt leaves the credential
    # in plaintext there.
    pry_xdg = root / ".local" / "share" / "pry" / "pry_history"
    pry_xdg.parent.mkdir(parents=True, exist_ok=True)
    pry_xdg.write_text(
        'dsn = "mysql://tracefixture:'
        + DUMMIES["pry_xdg_history_uri_password"]
        + '@db.example.invalid:3306/app\n'
        'api_key = "'
        + DUMMIES["pry_xdg_history_api_key"]
        + '"\n'
        "1 + 1\n",
        encoding="utf-8",
    )
    # --- pry-history (pry-history): ~/.pry_history
    # Per the Pry wiki, Pry.config.history_file
    # defaults to ~/.pry_history and inputs are
    # appended verbatim, so a connection string or an
    # API key assignment typed at the Pry prompt
    # leaves the credential in plaintext there.
    (root / ".pry_history").write_text(
        'dsn = "mysql://tracefixture:'
        + DUMMIES["pry_history_uri_password"]
        + '@db.example.invalid:3306/app"\n'
        'api_key = "'
        + DUMMIES["pry_history_api_key"]
        + '"\n'
        "1 + 1\n",
        encoding="utf-8",
    )
    # --- yacas-history (yacas-history): ~/.yacas_history
    # Per the Yacas function reference (HistorySize),
    # when exiting, yacas saves the command line
    # history to ~/.yacas_history, so a connection
    # string or an API key assignment typed at the
    # Yacas prompt leaves the credential in plaintext
    # there.
    (root / ".yacas_history").write_text(
        'dsn := "postgres://tracefixture:'
        + DUMMIES["yacas_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'api_key = "'
        + DUMMIES["yacas_history_api_key"]
        + '";\n'
        "2 + 2;\n",
        encoding="utf-8",
    )
    # --- qalc-history (qalc-history):
    # ~/.local/state/qalculate/qalc.history
    # Per the qalc source (src/qalc.cc), qalc reads
    # and writes its readline history at qalc.history
    # in the local state directory, so a connection
    # string or an API key assignment typed at the
    # qalc prompt leaves the credential in plaintext
    # there.
    (root / ".local" / "state" / "qalculate").mkdir(parents=True, exist_ok=True)
    (root / ".local" / "state" / "qalculate" / "qalc.history").write_text(
        'dsn = "postgres://tracefixture:'
        + DUMMIES["qalc_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["qalc_history_api_key"]
        + '"\n'
        "2 + 2\n",
        encoding="utf-8",
    )
    # --- csi-history (csi-history):
    # ~/.csi_history
    # Per the CHICKEN manual and the readline /
    # breadline egg documentation, csi session
    # history installed with those eggs is saved
    # to ~/.csi.history / ~/.csi_history, so a
    # connection string or an API key assignment
    # typed at the csi prompt leaves the credential
    # in plaintext there.
    (root / ".csi_history").write_text(
        'dsn = "postgres://tracefixture:'
        + DUMMIES["csi_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["csi_history_api_key"]
        + '"\n'
        "(+ 1 2)\n",
        encoding="utf-8",
    )
    # --- gosh-history (gosh-history):
    # ~/.gosh_history
    # Per the Gauche Users' Reference, the gosh
    # REPL saves its input history by default to
    # ~/.gosh_history, so a connection string or an
    # API key assignment typed at the gosh prompt
    # leaves the credential in plaintext there.
    (root / ".gosh_history").write_text(
        'dsn = "postgres://tracefixture:'
        + DUMMIES["gosh_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["gosh_history_api_key"]
        + '"\n'
        "(+ 1 2)\n",
        encoding="utf-8",
    )
    # --- hy-history (hy-history):
    # ~/.hy-history
    # Per Hy's documentation (docs/env_var.rst),
    # HY_HISTORY defaults to ~/.hy-history, the
    # path to which REPL input history is saved,
    # so a connection string or an API key
    # assignment typed at the Hy prompt leaves
    # the credential in plaintext there.
    (root / ".hy-history").write_text(
        'dsn = "postgres://tracefixture:'
        + DUMMIES["hy_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["hy_history_api_key"]
        + '"\n'
        "(+ 1 2)\n",
        encoding="utf-8",
    )
    # --- macaulay2-history (macaulay2-history):
    # ~/.Macaulay2/history.m2
    # Per Macaulay2's documentation, the application
    # directory is ~/.Macaulay2 on Unix and a log of
    # the user's inputs is stored in history.m2
    # there, so a connection string or an API key
    # assignment typed at the M2 prompt leaves the
    # credential in plaintext there.
    (root / ".Macaulay2").mkdir(parents=True, exist_ok=True)
    (root / ".Macaulay2" / "history.m2").write_text(
        'dsn = "postgres://tracefixture:'
        + DUMMIES["macaulay2_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["macaulay2_history_api_key"]
        + '"\n'
        "R = QQ[x,y]\n",
        encoding="utf-8",
    )
    # --- ksql-history (ksql-history):
    # ~/.ksql-history
    # Per the ksqlDB CLI source (Console.java), the
    # command history file defaults to
    # ~/.ksql-history and every entered line is
    # saved there, so a connection URL or an API
    # key assignment typed at the ksql prompt
    # leaves the credential in plaintext there.
    (root / ".ksql-history").write_text(
        'connection_url = "postgres://tracefixture:'
        + DUMMIES["ksql_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["ksql_history_api_key"]
        + '"\n'
        "SELECT * FROM s EMIT CHANGES;\n",
        encoding="utf-8",
    )
    # --- pig-history (pig-history):
    # ~/.pig_history
    # Per Apache Pig's own source (Main.java), the
    # Grunt shell's history file is .pig_history in
    # the user's home directory and Pig Latin
    # statements are saved there, so a connection
    # string or an API key assignment typed at the
    # grunt> prompt leaves the credential in
    # plaintext there.
    (root / ".pig_history").write_text(
        'dsn = "postgres://tracefixture:'
        + DUMMIES["pig_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["pig_history_api_key"]
        + '"\n'
        "customers = LOAD 'customers.txt' USING PigStorage(',');\n",
        encoding="utf-8",
    )
    # --- singular-history (singular-history):
    # ~/.singularhistory
    # Per the Singular manual (3.1.5), the default
    # cross-session input history file is
    # .singularhistory in the user's home directory
    # and input lines are saved there, so a
    # connection string or an API key assignment
    # typed at the Singular prompt leaves the
    # credential in plaintext there.
    (root / ".singularhistory").write_text(
        'dsn = "postgres://tracefixture:'
        + DUMMIES["singular_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["singular_history_api_key"]
        + '"\n'
        "ring r = 0, (x,y), dp;\n",
        encoding="utf-8",
    )
    # --- numbat-history (numbat-history):
    # ~/.local/share/numbat/history
    # Per Numbat's own source (numbat-cli/src/main.rs,
    # get_history_path), the REPL history file is
    # "history" in a "numbat" folder under the
    # platform data directory and entered lines are
    # appended there, so a connection string or an
    # API key assignment typed at the Numbat prompt
    # leaves the credential in plaintext there.
    (root / ".local" / "share" / "numbat").mkdir(parents=True, exist_ok=True)
    (root / ".local" / "share" / "numbat" / "history").write_text(
        'let dsn = "postgres://tracefixture:'
        + DUMMIES["numbat_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'let api_key = "'
        + DUMMIES["numbat_history_api_key"]
        + '"\n'
        "2 meter -> centimeter\n",
        encoding="utf-8",
    )
    # --- idris-history (idris-history):
    # ~/.idris/repl/history
    # Per the Idris changelog (idris package on
    # Hackage), the REPL stores a command history
    # in ~/.idris/repl/history and entered lines
    # are saved there, so a connection string or
    # an API key assignment typed at the Idris
    # prompt leaves the credential in plaintext
    # there. (The ("history", ...) EXPECTED pairs
    # already exist from numbat-history.)
    (root / ".idris" / "repl").mkdir(parents=True, exist_ok=True)
    (root / ".idris" / "repl" / "history").write_text(
        'dsn = "postgres://tracefixture:'
        + DUMMIES["idris_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["idris_history_api_key"]
        + '"\n'
        ":t plus\n",
        encoding="utf-8",
    )
    # --- gore-history (gore-history):
    # ~/.gore/history
    # Per gore's own source (gore.go homeDir()),
    # gore's home is ~/.gore by default (or
    # $XDG_DATA_HOME/gore) and its readline
    # history is a file named "history" inside
    # it; entered lines are saved there, so a
    # connection string or an API key assignment
    # typed at the gore prompt leaves the
    # credential in plaintext there. (The
    # ("history", ...) EXPECTED pairs already
    # exist from numbat-history.)
    (root / ".gore").mkdir(parents=True, exist_ok=True)
    (root / ".gore" / "history").write_text(
        'dsn := "postgres://tracefixture:'
        + DUMMIES["gore_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["gore_history_api_key"]
        + '"\n'
        'fmt.Println("hello")\n',
        encoding="utf-8",
    )
    # --- gambit-history (gambit-history):
    # ~/.gambit_history
    # Per Gambit's own source (lib/_repl.scm),
    # the REPL history path is
    # (in-homedir ".gambit_history"); entered
    # lines are saved there, so a connection
    # string or an API key assignment typed at
    # the gsi prompt leaves the credential in
    # plaintext there.
    (root / ".gambit_history").write_text(
        'dsn = "postgres://tracefixture:'
        + DUMMIES["gambit_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["gambit_history_api_key"]
        + '"\n'
        '(+ 1 2)\n',
        encoding="utf-8",
    )
    # --- hilbish-history (hilbish-history):
    # ~/.local/share/hilbish/.hilbish-history and
    # %APPDATA%/hilbish/.hilbish-history
    # Per Hilbish's own source (main.go), the
    # default history path is
    # <userDataDir>/hilbish/.hilbish-history;
    # entered command lines are saved there, so an
    # exported connection string or API key typed
    # at the Hilbish prompt leaves the credential
    # in plaintext there.
    for _hb_dir in (
        root / ".local" / "share" / "hilbish",
        root / "AppData" / "Roaming" / "hilbish",
    ):
        _hb_dir.mkdir(parents=True, exist_ok=True)
        (_hb_dir / ".hilbish-history").write_text(
            'export DSN="postgres://tracefixture:'
            + DUMMIES["hilbish_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'export API_KEY="'
            + DUMMIES["hilbish_history_api_key"]
            + '"\n'
            'ls -la\n',
            encoding="utf-8",
        )
    # --- osh-history (osh-history):
    # ~/.local/share/oils/osh_history,
    # ~/.config/oils/osh_history and
    # ~/.config/oil/osh_history
    # Per the Oils Getting Started documentation,
    # ~/.local/share/oils is the directory created
    # "for osh_history" (older documentation
    # placed the file in the config directory);
    # entered command lines are saved there, so an
    # exported connection string or API key typed
    # at the OSH prompt leaves the credential
    # in plaintext there.
    for _osh_dir in (
        root / ".local" / "share" / "oils",
        root / ".config" / "oils",
        root / ".config" / "oil",
    ):
        _osh_dir.mkdir(parents=True, exist_ok=True)
        (_osh_dir / "osh_history").write_text(
            'export DSN="postgres://tracefixture:'
            + DUMMIES["osh_history_uri_password"]
            + '@db.example.invalid:5432/app"\n'
            'export API_KEY="'
            + DUMMIES["osh_history_api_key"]
            + '"\n'
            'ls -la\n',
            encoding="utf-8",
        )
    # --- ion-history (ion-history):
    # ~/.local/share/ion/history
    # Per the Ion documentation, the history
    # file is located by default in
    # $HOME/.local/share/ion/history; entered
    # command lines are saved there, so an
    # exported connection string or API key typed
    # at the Ion prompt leaves the credential
    # in plaintext there.
    _ion_dir = root / ".local" / "share" / "ion"
    _ion_dir.mkdir(parents=True, exist_ok=True)
    (_ion_dir / "history").write_text(
        'export DSN="postgres://tracefixture:'
        + DUMMIES["ion_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'export API_KEY="'
        + DUMMIES["ion_history_api_key"]
        + '"\n'
        'ls -la\n',
        encoding="utf-8",
    )
    # --- basex-history (basex-history):
    # ~/.basexhistory and ~/basex/.basexhistory
    # Per the BaseX Documentation, the
    # .basexhistory file in the BaseX home
    # directory contains the most recently
    # entered commands; entered commands are
    # saved there, so a connection string or
    # API key typed at the BaseX console leaves
    # the credential in plaintext there.
    _basex_lines = (
        'declare variable $dsn := "postgres://tracefixture:'
        + DUMMIES["basex_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'api_key = "'
        + DUMMIES["basex_history_api_key"]
        + '"\n'
        'for $x in 1 to 10 return $x\n'
    )
    (root / ".basexhistory").write_text(
        _basex_lines, encoding="utf-8")
    _basex_dir = root / "basex"
    _basex_dir.mkdir(parents=True, exist_ok=True)
    (_basex_dir / ".basexhistory").write_text(
        _basex_lines, encoding="utf-8")
    # --- rakudo-history (rakudo-history):
    # ~/.raku/rakudo-history and ~/.perl6/rakudo-history
    # Per the Raku Documentation, RAKUDO_HIST specifies
    # the location of the history file used by the line
    # editor; the default is ~/.raku/rakudo-history and
    # the pre-2020.02 default was ~/.perl6/rakudo-history.
    # Entered lines are saved there, so a connection
    # string or API key typed at the Raku REPL leaves
    # the credential in plaintext there.
    _rakudo_lines = (
        'my $dsn = "postgres://tracefixture:'
        + DUMMIES["rakudo_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'api_key = "'
        + DUMMIES["rakudo_history_api_key"]
        + '"\n'
        'say 1 + 2\n'
    )
    _raku_dir = root / ".raku"
    _raku_dir.mkdir(parents=True, exist_ok=True)
    (_raku_dir / "rakudo-history").write_text(
        _rakudo_lines, encoding="utf-8")
    _perl6_dir = root / ".perl6"
    _perl6_dir.mkdir(parents=True, exist_ok=True)
    (_perl6_dir / "rakudo-history").write_text(
        _rakudo_lines, encoding="utf-8")
    # --- vcli-history (vcli-history):
    # ~/.vcli-history
    # Per vcli's bundled vclirc, the default
    # history_file is ~/.vcli-history. Entered
    # queries are saved there verbatim, so a
    # connection string or API key typed at the
    # vcli prompt leaves the credential in
    # plaintext there.
    _vcli_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["vcli_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["vcli_history_api_key"]
        + '"\n'
        "SELECT 1;\n"
    )
    (root / ".vcli-history").write_text(
        _vcli_lines, encoding="utf-8")
    # --- babashka-history (babashka-history):
    # ~/.bb_repl_history
    # Per the Babashka book, the REPL saves
    # persistent history across sessions to
    # ~/.bb_repl_history by default. Entered
    # lines are saved there verbatim, so a
    # connection string or API key typed at the
    # Babashka REPL leaves the credential in
    # plaintext there.
    _babashka_lines = (
        '(def dsn "postgres://tracefixture:'
        + DUMMIES["babashka_history_uri_password"]
        + '@db.example.invalid:5432/app")\n'
        'api_key = "'
        + DUMMIES["babashka_history_api_key"]
        + '"\n'
        "(+ 1 2)\n"
    )
    (root / ".bb_repl_history").write_text(
        _babashka_lines, encoding="utf-8")
    # --- lftp-history (lftp-history):
    # ~/.local/share/lftp/rl_history and
    # ~/.lftp/rl_history
    # Per the lftp man page, cmd:save-rl-history
    # saves the readline history on exit to
    # ~/.local/share/lftp/rl_history (legacy:
    # ~/.lftp/rl_history). Entered commands are
    # saved there verbatim, so an open command
    # with a password in the URL userinfo leaves
    # the credential in plaintext there.
    _lftp_lines = (
        "open ftp://tracefixture:"
        + DUMMIES["lftp_history_uri_password"]
        + "@ftp.example.invalid/pub\n"
        'api_key = "'
        + DUMMIES["lftp_history_api_key"]
        + '"\n'
        "ls\n"
    )
    _lftp_dir = root / ".local" / "share" / "lftp"
    _lftp_dir.mkdir(parents=True, exist_ok=True)
    (_lftp_dir / "rl_history").write_text(
        _lftp_lines, encoding="utf-8")
    _lftp_legacy_dir = root / ".lftp"
    _lftp_legacy_dir.mkdir(parents=True, exist_ok=True)
    (_lftp_legacy_dir / "rl_history").write_text(
        "open ftp://tracefixture:"
        + DUMMIES["lftp_history_uri_password"]
        + "@ftp.example.invalid/pub\n",
        encoding="utf-8")
    # --- sqsh-history (sqsh-history):
    # ~/.sqsh_history
    # Per the sqsh(1) man page, when $histsave
    # is True sqsh writes its history buffer to
    # $HOME/.sqsh_history on exit. Batches are
    # saved there as entered, so a connection
    # string or API key typed at the sqsh prompt
    # leaves the credential in plaintext there.
    _sqsh_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["sqsh_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["sqsh_history_api_key"]
        + '"\n'
        "SELECT 1\n"
    )
    (root / ".sqsh_history").write_text(
        _sqsh_lines, encoding="utf-8")
    # --- aws-shell-history (aws-shell-history):
    # ~/.aws/shell/history
    # Per the aws-shell README (awslabs/aws-shell),
    # the aws-shell records the commands you run
    # and writes them to ~/.aws/shell/history.
    # Commands are saved there as entered, so a
    # connection string or API key typed at the
    # aws-shell prompt leaves the credential in
    # plaintext there. (The ("history", ...)
    # EXPECTED pairs are already covered by the
    # other history targets that use the same file
    # name.)
    _aws_shell_lines = (
        'ec2 run-instances --user-data "postgres://tracefixture:'
        + DUMMIES["aws_shell_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["aws_shell_history_api_key"]
        + '"\n'
        "ec2 describe-instances\n"
    )
    _aws_shell_dir = root / ".aws" / "shell"
    _aws_shell_dir.mkdir(parents=True, exist_ok=True)
    (_aws_shell_dir / "history").write_text(
        _aws_shell_lines, encoding="utf-8")
    # --- osquery-history (osquery-history):
    # ~/.osquery/.history
    # Per osquery's source (osquery/osquery),
    # the osqueryi shell loads and saves its
    # command history at
    # osqueryHomeDirectory() / ".history", and
    # osqueryHomeDirectory() resolves to
    # ~/.osquery. Queries are saved there as
    # entered, so a connection string or an API
    # key typed at the osqueryi prompt leaves
    # the credential in plaintext there. (The
    # (".history", ...) EXPECTED pairs are
    # already covered by the tcsh target, which
    # uses the same file name.)
    _osquery_lines = (
        'SELECT * FROM processes WHERE name = "postgres://tracefixture:'
        + DUMMIES["osquery_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["osquery_history_api_key"]
        + '"\n'
        "SELECT pid, name FROM processes;\n"
    )
    _osquery_dir = root / ".osquery"
    _osquery_dir.mkdir(parents=True, exist_ok=True)
    (_osquery_dir / ".history").write_text(
        _osquery_lines, encoding="utf-8")
    # --- bendsql-history (bendsql-history):
    # ~/.bendsql_history
    # Per bendsql's source (databendlabs/
    # bendsql), cli/src/session.rs
    # get_history_path() builds the history
    # path as {HOME}/.bendsql_history, and
    # cli/src/config.rs defaults save_history
    # to true. Statements are saved there as
    # entered, so a connection string or an API
    # key typed at the bendsql prompt leaves
    # the credential in plaintext there.
    _bendsql_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["bendsql_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["bendsql_history_api_key"]
        + '"\n'
        "SELECT number FROM numbers(3);\n"
    )
    (root / ".bendsql_history").write_text(
        _bendsql_lines, encoding="utf-8")
    # --- nebula-history (nebula-history):
    # ~/.nebula_history
    # Per the nebula-console source
    # (vesoft-inc/nebula-console), main.go
    # builds the interactive history file
    # path as path.Join($HOME,
    # ".nebula_history"). Entered statements
    # are saved there as entered, so a
    # connection string or an API key typed
    # at the nebula-console prompt leaves
    # the credential in plaintext there.
    _nebula_lines = (
        "RETURN 'postgres://tracefixture:"
        + DUMMIES["nebula_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["nebula_history_api_key"]
        + '"\n'
        "SHOW HOSTS;\n"
    )
    (root / ".nebula_history").write_text(
        _nebula_lines, encoding="utf-8")
    # --- edgedb-history (edgedb-history):
    # ~/.local/share/edgedb/edgeql.history
    # Per the Gel CLI source
    # (geldata/gel-cli), src/prompt.rs
    # builds the history path as the local
    # data dir / "edgedb" / "edgeql.history".
    # Entered commands are saved there as
    # entered, so a connection string or an
    # API key typed at the gel prompt
    # leaves the credential in plaintext
    # there.
    _edgedb_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["edgedb_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["edgedb_history_api_key"]
        + '"\n'
        "SELECT 1;\n"
    )
    (root / ".local" / "share" / "edgedb").mkdir(
        parents=True, exist_ok=True)
    (root / ".local" / "share" / "edgedb" / "edgeql.history").write_text(
        _edgedb_lines, encoding="utf-8")
    # --- dbsqlcli-history (dbsqlcli-history):
    # ~/.dbsqlcli/history
    # Per the dbsqlcli source
    # (databricks/databricks-sql-cli),
    # dbsqlclirc defaults history_file to
    # ~/.dbsqlcli/history and main.py loads
    # it with prompt_toolkit FileHistory.
    # Entered statements are saved there as
    # entered, so a connection string or an
    # API key typed at the dbsqlcli prompt
    # leaves the credential in plaintext
    # there. (The ("history", ...) EXPECTED
    # pairs are already covered by other
    # targets that use the same file name.)
    _dbsqlcli_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["dbsqlcli_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["dbsqlcli_history_api_key"]
        + '"\n'
        "SELECT 1;\n"
    )
    (root / ".dbsqlcli").mkdir(
        parents=True, exist_ok=True)
    (root / ".dbsqlcli" / "history").write_text(
        _dbsqlcli_lines, encoding="utf-8")
    # --- yash-history (yash-history):
    # ~/.yash_history (legacy default; the
    # current default is
    # ~/.local/state/yash/history)
    # Per the yash source (magicant/yash),
    # share/initialization/common sets the
    # default HISTFILE to
    # ${XDG_STATE_HOME:-~/.local/state}/yash/history
    # and keeps ~/.yash_history when it
    # already exists. Entered commands are
    # saved there as entered, so a
    # connection string passed to a command
    # or an API key assignment typed at the
    # yash prompt leaves the credential in
    # plaintext there.
    _yash_lines = (
        "psql postgres://tracefixture:"
        + DUMMIES["yash_history_uri_password"]
        + "@db.example.invalid:5432/app\n"
        'OPENAI_API_KEY="'
        + DUMMIES["yash_history_api_key"]
        + '"\n'
        "ls -la\n"
    )
    (root / ".yash_history").write_text(
        _yash_lines, encoding="utf-8")
    # --- gfsh-history (gfsh-history):
    # ~/.geode/.gfsh.history
    # Per the Apache Geode source
    # (apache/geode), geode-gfsh
    # GfshConfig.java defines HISTORY_FILE
    # as .gfsh.history inside
    # getHomeGemFireDirectory(), which
    # returns user.home + "/.geode".
    # Entered commands are saved there as
    # entered, so a connection string or an
    # API key assignment typed at the gfsh
    # prompt leaves the credential in
    # plaintext there.
    _gfsh_lines = (
        "connect postgres://tracefixture:"
        + DUMMIES["gfsh_history_uri_password"]
        + "@db.example.invalid:5432/app\n"
        'api_key = "'
        + DUMMIES["gfsh_history_api_key"]
        + '"\n'
        "list members\n"
    )
    _gfsh_dir = root / ".geode"
    _gfsh_dir.mkdir(parents=True, exist_ok=True)
    (_gfsh_dir / ".gfsh.history").write_text(
        _gfsh_lines, encoding="utf-8")
    # --- fauna-history (fauna-history):
    # ~/.fauna/history
    # Per the Fauna shell source
    # (fauna/fauna-shell), src/lib/
    # file-util.mjs initHistoryStorage()
    # joins the home directory with
    # .fauna/history, and src/commands/
    # shell.mjs passes that file to
    # shell.setupHistory(). Entered
    # commands are saved there as entered,
    # so a connection string or an API key
    # assignment typed at the shell leaves
    # the credential in plaintext there.
    # (The ("history", ...) EXPECTED pairs
    # are already covered by the other
    # history targets that use the same
    # file name.)
    _fauna_lines = (
        "connect postgres://tracefixture:"
        + DUMMIES["fauna_history_uri_password"]
        + "@db.example.invalid:5432/app\n"
        'api_key = "'
        + DUMMIES["fauna_history_api_key"]
        + '"\n'
        "Database.all()\n"
    )
    _fauna_dir = root / ".fauna"
    _fauna_dir.mkdir(parents=True, exist_ok=True)
    (_fauna_dir / "history").write_text(
        _fauna_lines, encoding="utf-8")
    # --- typedb-admin-history (typedb-admin-history):
    # ~/.typedb_admin_history
    # Per the TypeDB source (typedb/typedb),
    # admin/client/repl.rs defines
    # HISTORY_FILE as .typedb_admin_history,
    # history_path() joins it to the home
    # directory, and run_interactive() loads
    # and saves it with rustyline FileHistory
    # (auto_add_history true). Entered
    # commands are saved there as entered, so
    # a connection string or an API key
    # assignment typed at the admin prompt
    # leaves the credential in plaintext there.
    _typedb_admin_lines = (
        "connect postgres://tracefixture:"
        + DUMMIES["typedb_admin_history_uri_password"]
        + "@db.example.invalid:5432/app\n"
        'api_key = "'
        + DUMMIES["typedb_admin_history_api_key"]
        + '"\n'
        "server status\n"
    )
    (root / ".typedb_admin_history").write_text(
        _typedb_admin_lines, encoding="utf-8")
    # --- csvq-history (csvq-history):
    # ~/.csvq_history
    # Per the csvq source
    # (mithrandie/csvq),
    # lib/option/default_env.go sets the
    # default interactive_shell.history_file
    # to .csvq_history, and the docs say a
    # relative path is from the home dir.
    # Entered statements are saved there as
    # entered, so a connection string or an
    # API key typed at the csvq prompt
    # leaves the credential in plaintext
    # there.
    _csvq_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["csvq_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["csvq_history_api_key"]
        + '"\n'
        "SELECT 1;\n"
    )
    (root / ".csvq_history").write_text(
        _csvq_lines, encoding="utf-8")
    # --- limbo-history (limbo-history):
    # ~/.limbo_history
    # Per the Turso source
    # (tursodatabase/turso), cli/main.rs
    # defines HISTORY_FILE as
    # HOME_DIR.join(".limbo_history").
    # Entered commands are saved there as
    # entered, so a connection string or an
    # API key typed at the tursodb prompt
    # leaves the credential in plaintext
    # there.
    _limbo_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["limbo_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["limbo_history_api_key"]
        + '"\n'
        "SELECT 1;\n"
    )
    (root / ".limbo_history").write_text(
        _limbo_lines, encoding="utf-8")
    # --- gdasql-history (gdasql-history):
    # ~/.cache/libgda/gdadsl_history and
    # ~/.gdasql_history
    # Per the libgda source (GNOME/libgda),
    # tools/base/base-tool-input.c builds
    # the history file path as the user
    # cache dir / "libgda" /
    # BASE_TOOL_HISTORY_FILE, and
    # base-tool-defines.h defines that name
    # as "gdadsl_history"; the gda-sql man
    # page documents the default history
    # file name as .gdasql_history. Entered
    # SQL is saved there as entered, so a
    # connection string or an API key typed
    # at the gda-sql prompt leaves the
    # credential in plaintext there.
    _gdasql_lines = (
        "SELECT set_config('conn', 'postgres://tracefixture:"
        + DUMMIES["gdasql_history_uri_password"]
        + "@db.example.invalid:5432/app');\n"
        'api_key = "'
        + DUMMIES["gdasql_history_api_key"]
        + '"\n'
        "SELECT 1;\n"
    )
    _gdasql_dir = root / ".cache" / "libgda"
    _gdasql_dir.mkdir(parents=True, exist_ok=True)
    (_gdasql_dir / "gdadsl_history").write_text(
        _gdasql_lines, encoding="utf-8")
    (root / ".gdasql_history").write_text(
        "SELECT set_config('conn', 'postgres://tracefixture:"
        + DUMMIES["gdasql_history_uri_password"]
        + "@db.example.invalid:5432/app');\n"
        "SELECT 1;\n", encoding="utf-8")
    # --- fdbcli-history (fdbcli-history):
    # ~/.fdbcli_history
    # Per the FoundationDB source
    # (apple/foundationdb), fdbcli/fdbcli.cpp
    # builds the history file path as
    # joinPath(getUserHomeDirectory(),
    # ".fdbcli_history") and loads / saves
    # it with linenoise. Entered commands
    # are saved there as entered, so a
    # connection string or an API key typed
    # at the fdb> prompt leaves the
    # credential in plaintext there.
    _fdbcli_lines = (
        "set app_config 'postgres://tracefixture:"
        + DUMMIES["fdbcli_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["fdbcli_history_api_key"]
        + '"\n'
        "status\n"
    )
    (root / ".fdbcli_history").write_text(
        _fdbcli_lines, encoding="utf-8")
    # --- rqlite-history (rqlite-history):
    # ~/.rqlite_history
    # Per the rqlite source
    # (rqlite/rqlite), cmd/rqlite/history/
    # paths.go sets the history filename to
    # .rqlite_history and joins it with the
    # user's home directory. Entered commands
    # are saved there as entered, so a
    # connection string or an API key typed
    # at the rqlite prompt leaves the
    # credential in plaintext there.
    _rqlite_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["rqlite_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["rqlite_history_api_key"]
        + '"\n'
        "SELECT * FROM foo;\n"
    )
    (root / ".rqlite_history").write_text(
        _rqlite_lines, encoding="utf-8")
    # --- mgconsole-history (mgconsole-history):
    # ~/.memgraph/client_history
    # Per the mgconsole source
    # (memgraph/mgconsole), constants.hpp sets
    # the default history directory to
    # ~/.memgraph and the history filename to
    # client_history. Entered queries are saved
    # there as entered, so a connection string
    # or an API key typed at the mgconsole
    # prompt leaves the credential in plaintext
    # there.
    _mgconsole_lines = (
        "RETURN 'postgres://tracefixture:"
        + DUMMIES["mgconsole_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["mgconsole_history_api_key"]
        + '"\n'
        "MATCH (n) RETURN n;\n"
    )
    _mgconsole_dir = root / ".memgraph"
    _mgconsole_dir.mkdir(parents=True, exist_ok=True)
    (_mgconsole_dir / "client_history").write_text(
        _mgconsole_lines, encoding="utf-8")
    # --- orientdb-history (orientdb-history):
    # ~/.orientdb_history
    # Per the OrientDB source
    # (orientechnologies/orientdb),
    # TTYConsoleReader.java defines HISTORY_FILE_NAME
    # as ".orientdb_history", so the console saves
    # entered commands there. A connection string
    # or an API key typed at the console prompt leaves
    # the credential in plaintext there.
    _orientdb_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["orientdb_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["orientdb_history_api_key"]
        + '"\n'
        "SELECT * FROM Person;\n"
    )
    (root / ".orientdb_history").write_text(
        _orientdb_lines, encoding="utf-8")
    # --- isql-history (isql-history):
    # ~/.isql_history
    # Per the unixODBC source (lurcher/unixODBC),
    # exe/isql.c builds the history path as
    # $HOME/.isql_history, so the isql shell saves
    # entered statements there. A connection string
    # or an API key typed at the isql prompt leaves
    # the credential in plaintext there.
    _isql_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["isql_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["isql_history_api_key"]
        + '"\n'
        "SELECT * FROM users;\n"
    )
    (root / ".isql_history").write_text(
        _isql_lines, encoding="utf-8")
    # --- taos-history (taos-history):
    # ~/.taos_history
    # Per TDengine's source (taosdata/TDengine),
    # tools/shell/inc/shellInt.h defines
    # SHELL_HISTORY_FILE as ".taos_history", so
    # the taos shell saves entered statements
    # there. A connection string or an API key
    # typed at the taos prompt leaves the
    # credential in plaintext there.
    _taos_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["taos_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["taos_history_api_key"]
        + '"\n'
        "SHOW DATABASES;\n"
    )
    (root / ".taos_history").write_text(
        _taos_lines, encoding="utf-8")
    # --- kuzu-history (kuzu-history):
    # ~/.kuzu/history.txt
    # Per Kuzu's source (kuzudb/kuzu),
    # tools/shell/shell_runner.cpp sets the
    # history file name to history.txt and
    # resolves the default history path to
    # {HOME}/.kuzu/history.txt. Entered
    # commands are saved there as entered, so
    # a connection string or an API key typed
    # at the Kuzu shell prompt leaves the
    # credential in plaintext there. (The
    # ("history.txt", ...) EXPECTED pairs are
    # already covered by the other history
    # targets that use the same file name.)
    _kuzu_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["kuzu_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["kuzu_history_api_key"]
        + '"\n'
        "MATCH (n) RETURN n;\n"
    )
    _kuzu_dir = root / ".kuzu"
    _kuzu_dir.mkdir(parents=True, exist_ok=True)
    (_kuzu_dir / "history.txt").write_text(
        _kuzu_lines, encoding="utf-8")
    # --- ladybug-history (ladybug-history):
    # ~/.lbdb/history.txt
    # Per LadybugDB's source
    # (ladybugdb/ladybug),
    # tools/shell/shell_runner.cpp sets the
    # history file name to history.txt and
    # resolves the default history path to
    # {HOME}/.lbdb/history.txt. Entered
    # commands are saved there as entered, so
    # a connection string or an API key typed
    # at the Ladybug shell prompt leaves the
    # credential in plaintext there. (The
    # ("history.txt", ...) EXPECTED pairs are
    # already covered by the other history
    # targets that use the same file name.)
    _ladybug_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["ladybug_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["ladybug_history_api_key"]
        + '"\n'
        "MATCH (n) RETURN n;\n"
    )
    _ladybug_dir = root / ".lbdb"
    _ladybug_dir.mkdir(parents=True, exist_ok=True)
    (_ladybug_dir / "history.txt").write_text(
        _ladybug_lines, encoding="utf-8")
    # --- accumulo-history (accumulo-history):
    # ~/.accumulo/shell_history.txt
    # Per Apache Accumulo's source (apache/accumulo:
    # shell/src/main/java/org/apache/accumulo/shell/
    # Shell.java defines HISTORY_DIR_NAME as
    # ".accumulo" and HISTORY_FILE_NAME as
    # "shell_history.txt"), the Accumulo shell saves
    # the entered commands to
    # ~/.accumulo/shell_history.txt in plaintext.
    # A connection string with an embedded password
    # or an API key assignment typed at the prompt
    # therefore leaves the credential in plaintext
    # there.
    _accumulo_lines = (
        "postgres://tracefixture:"
        + DUMMIES["accumulo_history_uri_password"]
        + "@db.example.invalid:5432/app\n"
        'api_key = "'
        + DUMMIES["accumulo_history_api_key"]
        + '"\n'
        "scan -t users\n"
    )
    _accumulo_dir = root / ".accumulo"
    _accumulo_dir.mkdir(parents=True, exist_ok=True)
    (_accumulo_dir / "shell_history.txt").write_text(
        _accumulo_lines, encoding="utf-8")
    # --- less-history (less-history):
    # ~/.lesshst
    # Per the less man page (LESSHISTFILE), less
    # remembers search commands and shell commands
    # between invocations in ~/.lesshst in
    # plaintext, with entries stored as entered.
    # A shell command run from less that invokes
    # a database client with a connection string,
    # or a search for an API key assignment line,
    # therefore leaves the credential in plaintext
    # there.
    _lesshst_lines = (
        ".shell\n"
        "!psql postgres://tracefixture:"
        + DUMMIES["less_history_uri_password"]
        + "@db.example.invalid:5432/app\n"
        ".search\n"
        'api_key = "'
        + DUMMIES["less_history_api_key"]
        + '"\n'
        "TODO\n"
    )
    (root / ".lesshst").write_text(
        _lesshst_lines, encoding="utf-8")
    # --- msf-history (msf-history):
    # ~/.msf4/history
    # Per the Metasploit Framework source
    # (lib/msf/base/config.rb), the framework
    # config root defaults to ~/.msf4 and the
    # console history file is <config root>/history,
    # where console commands are persisted in
    # plaintext as entered. A db_connect line
    # carrying a database connection URL with an
    # embedded password, or an API key assignment
    # typed at the console, therefore leaves the
    # credential in plaintext there.
    _msf_dir = root / ".msf4"
    _msf_dir.mkdir(parents=True, exist_ok=True)
    _msf_lines = (
        "db_connect postgresql://tracefixture:"
        + DUMMIES["msf_history_uri_password"]
        + "@db.example.invalid:5432/msf\n"
        'api_key = "'
        + DUMMIES["msf_history_api_key"]
        + '"\n'
        "use exploit/multi/handler\n"
    )
    (_msf_dir / "history").write_text(
        _msf_lines, encoding="utf-8")
    # --- viminfo (viminfo):
    # ~/.viminfo
    # Per Vim's documentation (:help viminfo),
    # Vim writes the command-line history, the
    # search string history, the input-line
    # history and the contents of registers to
    # ~/.viminfo in plaintext, with history
    # entries stored as entered. A shell escape
    # running a database client with a
    # connection string, or a :let assignment of
    # an API key, therefore leaves the credential
    # in plaintext there.
    _viminfo_lines = (
        "# Command Line History (newest to oldest):\n"
        ":!psql postgres://tracefixture:"
        + DUMMIES["viminfo_uri_password"]
        + "@db.example.invalid:5432/app\n"
        ':let api_key = "'
        + DUMMIES["viminfo_api_key"]
        + '"\n'
        ":wq\n"
    )
    (root / ".viminfo").write_text(
        _viminfo_lines, encoding="utf-8")
    # --- athenacli-history (athenacli-history):
    # ~/.athenacli/history
    # Per athenacli's bundled athenaclirc, the
    # default history_file is ~/.athenacli/history.
    # Entered queries are saved there verbatim, so a
    # connection string or API key typed at the
    # athenacli prompt leaves the credential in
    # plaintext there. (The ("history", ...)
    # EXPECTED pairs are already covered by the
    # other history targets that use the same file
    # name.)
    _athenacli_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["athenacli_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["athenacli_history_api_key"]
        + '"\n'
        "SELECT 1;\n"
    )
    _athenacli_dir = root / ".athenacli"
    _athenacli_dir.mkdir(parents=True, exist_ok=True)
    (_athenacli_dir / "history").write_text(
        _athenacli_lines, encoding="utf-8")
    # --- litecli-history (litecli-history):
    # ~/.config/litecli/history and
    # ~/AppData/Local/dbcli/litecli/history
    # Per litecli's bundled liteclirc and config.py,
    # history_file = default resolves to
    # config_location() + "history". Entered queries
    # are saved there verbatim, so a connection string
    # or API key typed at the litecli prompt leaves
    # the credential in plaintext there. (The
    # ("history", ...) EXPECTED pairs are already
    # covered by the other history targets that use
    # the same file name.)
    _litecli_lines = (
        "SELECT 'postgres://tracefixture:"
        + DUMMIES["litecli_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'api_key = "'
        + DUMMIES["litecli_history_api_key"]
        + '"\n'
        "SELECT 1;\n"
    )
    _litecli_dir = root / ".config" / "litecli"
    _litecli_dir.mkdir(parents=True, exist_ok=True)
    (_litecli_dir / "history").write_text(
        _litecli_lines, encoding="utf-8")
    _litecli_win_dir = root / "AppData" / "Local" / "dbcli" / "litecli"
    _litecli_win_dir.mkdir(parents=True, exist_ok=True)
    (_litecli_win_dir / "history").write_text(
        _litecli_lines, encoding="utf-8")
    # --- sqlite-history (sqlite-history):
    # ~/.local/state/sqlite_history and ~/.sqlite_history
    # Per the sqlite3(1) man page's HISTORY FILE
    # section, the shell saves interactively entered
    # statements and meta-commands to the XDG state
    # history file, falling back to ~/.sqlite_history,
    # so a database opened through a URI carrying a
    # password leaves the credential in plaintext.
    for _hist in (root / ".local" / "state" / "sqlite_history",
                  root / ".sqlite_history"):
        _hist.parent.mkdir(parents=True, exist_ok=True)
        _hist.write_text(
            '.open "mysql://tracefixture:'
            + DUMMIES["sqlite_history_uri_password"]
            + '@db.example.invalid:3306/app"\n'
            ".open file:app.db?password="
            + DUMMIES["sqlite_history_uri_param"]
            + "\n"
            "SELECT 42;\n",
            encoding="utf-8",
        )
    # --- fish-history (fish-history):
    # ~/.local/share/fish/fish_history
    # Per the fish history(1) manual, interactive
    # commands are logged by default to
    # $XDG_DATA_HOME/fish/fish_history, so a
    # command setting an environment variable to a
    # connection string or an API key leaves the
    # credential in plaintext there.
    _hist = root / ".local" / "share" / "fish" / "fish_history"
    _hist.parent.mkdir(parents=True, exist_ok=True)
    _hist.write_text(
        '- cmd: set -gx DATABASE_URL "mysql://tracefixture:'
        + DUMMIES["fish_history_uri_password"]
        + '@db.example.invalid:3306/app"\n'
        "  when: 1700000000\n"
        '- cmd: set -gx OPENAI_API_KEY "'
        + DUMMIES["fish_history_openai_key"]
        + '"\n'
        "  when: 1700000001\n"
        "- cmd: echo hello\n",
        encoding="utf-8",
    )
    # --- nushell-history (nushell-history):
    # ~/.config/nushell/history.txt and
    # ~/.config/nushell/history.sqlite3
    # Per Nushell's $nu constant, the history
    # file lives in the Nushell config directory
    # as history.txt (plaintext format) or
    # history.sqlite3 (sqlite format), so a
    # command setting an environment variable to
    # a connection string or an API key leaves
    # the credential in plaintext there.
    _nudir = root / ".config" / "nushell"
    _nudir.mkdir(parents=True, exist_ok=True)
    _nulines = (
        '$env.DATABASE_URL = "postgres://tracefixture:'
        + DUMMIES["nushell_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        '$env.API_KEY = "'
        + DUMMIES["nushell_history_api_key"]
        + '"\n'
        "ls\n"
    )
    (_nudir / "history.txt").write_text(_nulines, encoding="utf-8")
    (_nudir / "history.sqlite3").write_text(_nulines, encoding="utf-8")
    # --- elvish-history (elvish-history):
    # ~/.local/state/elvish/db.bolt
    # Per the Elvish reference documentation,
    # Elvish in interactive mode keeps command
    # history in the db.bolt database file under
    # ~/.local/state/elvish, so a connection string
    # or an API key typed at the Elvish prompt
    # leaves the credential there.
    _elidir = root / ".local" / "state" / "elvish"
    _elidir.mkdir(parents=True, exist_ok=True)
    (_elidir / "db.bolt").write_text(
        'set-env DATABASE_URL postgres://appuser:'
        + DUMMIES["elvish_history_uri_password"]
        + '@db.example.invalid:5432/app\n'
        'var API_KEY = "'
        + DUMMIES["elvish_history_api_key"]
        + '"\n'
        "ls\n",
        encoding="utf-8",
    )
    # --- tcsh-history (tcsh-history):
    # ~/.history
    # Per the tcsh(1) manual page, tcsh keeps its
    # command history in the histfile, which defaults
    # to ~/.history, so a connection string or an API
    # key typed at the tcsh prompt leaves the
    # credential there.
    (root / ".history").write_text(
        'setenv DATABASE_URL postgres://appuser:'
        + DUMMIES["tcsh_history_uri_password"]
        + '@db.example.invalid:5432/app\n'
        'set API_KEY = "'
        + DUMMIES["tcsh_history_api_key"]
        + '"\n'
        "ls\n",
        encoding="utf-8",
    )
    # --- ash-history (ash-history):
    # ~/.ash_history
    # Per the BusyBox source (mirror/busybox,
    # shell/ash.c), ash sets HISTFILE to
    # $HOME/.ash_history when HISTFILE is unset and
    # saves the interactive command history there, so
    # a connection string or an API key typed at the
    # ash prompt leaves the credential there.
    (root / ".ash_history").write_text(
        'export DATABASE_URL=postgres://appuser:'
        + DUMMIES["ash_history_uri_password"]
        + '@db.example.invalid:5432/app\n'
        'export API_KEY="'
        + DUMMIES["ash_history_api_key"]
        + '"\n'
        "ls\n",
        encoding="utf-8",
    )
    # --- planck-history (planck-history):
    # ~/.planck_history
    # Per the Planck documentation and source
    # (planck-c/repl.c), the Planck ClojureScript
    # REPL saves the last 100 entered lines in
    # ~/.planck_history, so a connection string or
    # an API key assignment typed at the Planck
    # prompt leaves the credential there.
    (root / ".planck_history").write_text(
        '(def dsn "postgres://appuser:'
        + DUMMIES["planck_history_uri_password"]
        + '@db.example.invalid:5432/app")\n'
        'api_key = "'
        + DUMMIES["planck_history_api_key"]
        + '"\n'
        "(+ 1 2)\n",
        encoding="utf-8",
    )
    # --- evcxr-history (evcxr-history):
    # ~/.config/evcxr/history.txt (Linux default),
    # ~/Library/Application Support/evcxr/history.txt
    # (macOS) and %AppData%/Roaming/evcxr/history.txt
    # (Windows). Per the evcxr source
    # (evcxr_repl/src/bin/evcxr.rs), the REPL loads
    # and saves its line history in history.txt inside
    # its config directory, so a connection string or
    # an API key assignment typed at the evcxr prompt
    # leaves the credential there.
    _evcxr_dir = root / ".config" / "evcxr"
    _evcxr_dir.mkdir(parents=True, exist_ok=True)
    (_evcxr_dir / "history.txt").write_text(
        'let dsn = "postgres://appuser:'
        + DUMMIES["evcxr_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'api_key = "'
        + DUMMIES["evcxr_history_api_key"]
        + '"\n'
        "let x = 5;\n",
        encoding="utf-8",
    )
    # --- abs-history (abs-history):
    # ~/.abs_history. Per the ABS source
    # (abs-lang/abs, terminal/history.go) and the
    # "Configuring the REPL" documentation, the
    # ABS REPL restores and saves its command
    # history in the file named by ABS_HISTORY_FILE,
    # whose default is ~/.abs_history, so a
    # connection string or an API key assignment
    # typed at the ABS prompt leaves the credential
    # there.
    (root / ".abs_history").write_text(
        'dsn = "postgres://appuser:'
        + DUMMIES["abs_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["abs_history_api_key"]
        + '"\n'
        'echo("hello")\n',
        encoding="utf-8",
    )
    # --- coffee-history (coffee-history):
    # ~/.coffee_history. Per the CoffeeScript
    # source (jashkenas/coffeescript,
    # src/repl.coffee), the CoffeeScript REPL's
    # default historyFile is
    # path.join(XDG_CACHE_HOME or HOME,
    # '.coffee_history') and addHistory appends
    # every entered line to it, so with
    # XDG_CACHE_HOME unset a connection string or
    # an API key assignment typed at the coffee
    # prompt leaves the credential there.
    (root / ".coffee_history").write_text(
        'dsn = "postgres://appuser:'
        + DUMMIES["coffee_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["coffee_history_api_key"]
        + '"\n'
        'console.log "hello"\n',
        encoding="utf-8",
    )
    # --- csharp-history (csharp-history):
    # ~/.config/csharp.history (Unix
    # ApplicationData location). Per the Mono
    # source (mono/mono, mcs/tools/csharp), the
    # Mono C# REPL's LineEditor History class
    # loads and saves every entered line in
    # Path.Combine(ApplicationData, "csharp")
    # + ".history", so a connection string or
    # an API key assignment typed at the csharp
    # prompt leaves the credential there.
    _csharp_dir = root / ".config"
    _csharp_dir.mkdir(parents=True, exist_ok=True)
    (_csharp_dir / "csharp.history").write_text(
        'var dsn = "postgres://appuser:'
        + DUMMIES["csharp_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'var api_key = "'
        + DUMMIES["csharp_history_api_key"]
        + '";\n'
        'Console.WriteLine("hello");\n',
        encoding="utf-8",
    )
    # --- libsql-history (libsql-history):
    # ~/.libsql_history. Per the libsql source
    # (tursodatabase/libsql, libsql-shell), the
    # libSQL shell loads its history from and
    # saves it back to home_dir() +
    # ".libsql_history", so a connection string
    # or an API key assignment typed at the
    # libsql prompt leaves the credential there.
    (root / ".libsql_history").write_text(
        ".open postgres://appuser:"
        + DUMMIES["libsql_history_uri_password"]
        + "@db.example.invalid:5432/app\n"
        'set api_key = "'
        + DUMMIES["libsql_history_api_key"]
        + '";\n'
        "SELECT 1;\n",
        encoding="utf-8",
    )
    # --- micropython-history (micropython-history):
    # ~/.micropython.history. Per the MicroPython
    # source (micropython/micropython,
    # ports/unix/input.c), the Unix port loads its
    # REPL history from and saves it back to
    # $HOME + "/.micropython.history", so a
    # connection string or an API key assignment
    # typed at the MicroPython prompt leaves the
    # credential there.
    (root / ".micropython.history").write_text(
        'connect("postgres://appuser:'
        + DUMMIES["micropython_history_uri_password"]
        + '@db.example.invalid:5432/app")\n'
        'api_key = "'
        + DUMMIES["micropython_history_api_key"]
        + '"\n'
        "print(1 + 1)\n",
        encoding="utf-8",
    )
    # --- gforth-history (gforth-history):
    # ~/.local/share/gforth/history and
    # ~/.gforth-history. Per the Gforth source
    # (forthy42/gforth, history.fs), the line
    # editor loads its history from and saves
    # it back to those default locations, so a
    # connection string or an API key assignment
    # typed at the Gforth prompt leaves the
    # credential there. (The ("history", ...)
    # EXPECTED pairs are already covered by the
    # other targets that use the same file name.)
    _gforth_lines = (
        's" postgres://appuser:'
        + DUMMIES["gforth_history_uri_password"]
        + '@db.example.invalid:5432/app" type\n'
        'api_key = "'
        + DUMMIES["gforth_history_api_key"]
        + '"\n'
        "1 2 + .\n"
    )
    _gforth_dir = root / ".local" / "share" / "gforth"
    _gforth_dir.mkdir(parents=True, exist_ok=True)
    (_gforth_dir / "history").write_text(
        _gforth_lines, encoding="utf-8")
    (root / ".gforth-history").write_text(
        _gforth_lines, encoding="utf-8")
    # --- root-history (root-history):
    # ~/.root_hist. Per the ROOT source
    # (root-project/root, core/rint/src/
    # TRint.cxx), TRint builds the default
    # history path as the home directory joined
    # with ".root_hist" and the interpreter
    # loads and saves the entered lines there,
    # so a connection string or an API key
    # assignment typed at the ROOT prompt
    # leaves the credential there.
    _root_lines = (
        'auto *s = TSQLServer::Connect("postgres://appuser:'
        + DUMMIES["root_history_uri_password"]
        + '@db.example.invalid:5432/app");\n'
        'std::string api_key = "'
        + DUMMIES["root_history_api_key"]
        + '";\n'
        "int x = 5;\n"
    )
    (root / ".root_hist").write_text(
        _root_lines, encoding="utf-8")
    # --- kalker-history (kalker-history):
    # ~/.cache/kalker/history.txt (Linux
    # default). Per the kalker source
    # (PaddiM8/kalker, cli/src/repl.rs), the
    # CLI builds its history path as the
    # platform cache directory joined with
    # "kalker/history.txt" and loads and
    # saves the entered lines there, so a
    # connection string or an API key
    # assignment typed at the kalker prompt
    # leaves the credential there. The
    # ("history.txt", ...) EXPECTED pairs are
    # already present via the other
    # history.txt targets, so none are added.
    _kalker_dir = root / ".cache" / "kalker"
    _kalker_dir.mkdir(parents=True, exist_ok=True)
    (_kalker_dir / "history.txt").write_text(
        'dsn = "postgres://appuser:'
        + DUMMIES["kalker_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["kalker_history_api_key"]
        + '"\n'
        "2 km -> m\n",
        encoding="utf-8")
    # --- inim-history (inim-history):
    # ~/.config/inim/history.nim (Linux
    # default). Per the INim source
    # (inim-repl/INim, inim.nim), INim sets
    # its config directory to Nim's
    # getConfigDir() joined with "inim" and,
    # with History/persistent on (the
    # default), loads and saves the REPL
    # history at "history.nim" in that
    # directory, so a connection string or
    # an API key assignment typed at the
    # INim prompt leaves the credential
    # there. The ("history.nim", ...)
    # EXPECTED pairs are added with this
    # target because the file name is
    # unique to INim.
    _inim_dir = root / ".config" / "inim"
    _inim_dir.mkdir(parents=True, exist_ok=True)
    (_inim_dir / "history.nim").write_text(
        'let dsn = "postgres://appuser:'
        + DUMMIES["inim_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'var api_key = "'
        + DUMMIES["inim_history_api_key"]
        + '"\n'
        "echo 1 + 2\n",
        encoding="utf-8")
    # --- jjs-history (jjs-history):
    # ~/.jjs.history (home directory).
    # Per the Nashorn source
    # (openjdk/nashorn, Main.java of the
    # jjs shell), jjs defines HIST_FILE as
    # user.home joined with ".jjs.history"
    # and its Console loads and persists
    # the entered lines there, so a
    # connection string or an API key
    # assignment typed at the jjs prompt
    # leaves the credential there. The
    # (".jjs.history", ...) EXPECTED pairs
    # are added with this target because
    # the file name is unique to jjs.
    (root / ".jjs.history").write_text(
        'var dsn = "postgres://appuser:'
        + DUMMIES["jjs_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'var api_key = "'
        + DUMMIES["jjs_history_api_key"]
        + '"\n'
        "print(1 + 2)\n",
        encoding="utf-8")
    # --- lumo-history (lumo-history):
    # ~/.lumo_history (home directory).
    # Per the Lumo source (anmonteiro/lumo,
    # src/js/repl.js), getHistoryFilePath()
    # joins os.homedir() with
    # ".lumo_history" and startREPL passes
    # it to replHistory, so a connection
    # string typed at the Lumo prompt
    # leaves the credential there. Only
    # the (".lumo_history",
    # "database_connection_url") EXPECTED
    # pair is added: the probe showed the
    # generic_assignment pattern does not
    # fire on idiomatic ClojureScript
    # definition forms (scala-history
    # precedent for a single-pattern
    # target).
    (root / ".lumo_history").write_text(
        '(def dsn "postgres://appuser:'
        + DUMMIES["lumo_history_uri_password"]
        + '@db.example.invalid:5432/app")\n'
        "(println (+ 1 2))\n",
        encoding="utf-8")
    # --- viro-history (viro-history):
    # ~/.viro_history (home directory).
    # Per the Viro source (viro-lang/viro,
    # internal/repl/repl.go), the REPL
    # defines historyFileName as
    # ".viro_history" and resolveHistoryPath
    # builds the default path in the home
    # directory, so a connection string or
    # an API key assignment typed at the
    # Viro prompt leaves the credential
    # there. The (".viro_history", ...)
    # EXPECTED pairs are added with this
    # target because the file name is
    # unique to Viro.
    (root / ".viro_history").write_text(
        "dsn: postgres://appuser:"
        + DUMMIES["viro_history_uri_password"]
        + "@db.example.invalid:5432/app\n"
        'api-key: "'
        + DUMMIES["viro_history_api_key"]
        + '"\n'
        "print 1 + 2\n",
        encoding="utf-8")
    # --- qjs-history (qjs-history):
    # ~/.qjs_history and
    # ~/.local/state/qjs_history.
    # Per the QuickJS-ng source
    # (quickjs-ng/quickjs, repl.js), the qjs
    # REPL resolves its history file through
    # config_file("qjs_history") to one of
    # those default locations and persists
    # the entered lines there as typed, so a
    # connection string or an API key
    # assignment typed at the qjs prompt
    # leaves the credential there. Both
    # (".qjs_history", ...) and
    # ("qjs_history", ...) EXPECTED pairs are
    # added with this target because both
    # file names are unique to QuickJS.
    _qjs_lines = (
        'var dsn = "postgres://appuser:'
        + DUMMIES["qjs_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'var api_key = "'
        + DUMMIES["qjs_history_api_key"]
        + '";\n'
        "console.log(1 + 2)\n"
    )
    (root / ".qjs_history").write_text(
        _qjs_lines, encoding="utf-8")
    _qjs_state_dir = root / ".local" / "state"
    _qjs_state_dir.mkdir(parents=True, exist_ok=True)
    (_qjs_state_dir / "qjs_history").write_text(
        _qjs_lines, encoding="utf-8")
    # --- gsql-history (gsql-history):
    # ~/.gsql_history (home directory).
    # Per the openGauss source (src/bin/psql/
    # input.cpp), gsql defines PSQLHISTORY as
    # ".gsql_history" and persists the entered
    # lines there with write_history(), so a
    # connection string or an API key
    # assignment typed at the gsql prompt
    # leaves the credential there. The
    # (".gsql_history", ...) EXPECTED pairs
    # are added with this target because the
    # file name is unique to gsql.
    (root / ".gsql_history").write_text(
        "SELECT 'postgres://appuser:"
        + DUMMIES["gsql_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'set api_key = "'
        + DUMMIES["gsql_history_api_key"]
        + '";\n'
        "SELECT 1;\n",
        encoding="utf-8")
    # --- ts-node-history (ts-node-history):
    # ~/.ts_node_repl_history (home directory).
    # Per the ts-node README (TS_NODE_HISTORY
    # section), the ts-node REPL history file
    # defaults to ~/.ts_node_repl_history, so a
    # connection string or an API key
    # assignment typed at the ts-node REPL
    # leaves the credential there. The
    # (".ts_node_repl_history", ...) EXPECTED
    # pairs are added with this target because
    # the file name is unique to ts-node.
    (root / ".ts_node_repl_history").write_text(
        'const dsn = "postgres://appuser:'
        + DUMMIES["ts_node_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'const api_key = "'
        + DUMMIES["ts_node_history_api_key"]
        + '";\n'
        "console.log(1 + 2);\n",
        encoding="utf-8")
    # --- ybsql-history (ybsql-history):
    # ~/.ybsql_history (home directory).
    # Per Yellowbrick's official ybsql
    # documentation (ybsql Properties,
    # HISTFILE), the ybsql history file
    # defaults to ~/.ybsql_history, so a
    # connection string or an API key
    # assignment typed at the ybsql prompt
    # leaves the credential there. The
    # (".ybsql_history", ...) EXPECTED
    # pairs are added with this target because
    # the file name is unique to ybsql.
    (root / ".ybsql_history").write_text(
        "SELECT 'postgres://appuser:"
        + DUMMIES["ybsql_history_uri_password"]
        + "@db.example.invalid:5432/app';\n"
        'set api_key = "'
        + DUMMIES["ybsql_history_api_key"]
        + '";\n'
        "SELECT 1;\n",
        encoding="utf-8")
    # --- cryptol-history (cryptol-history):
    # ~/.cryptol_history (home directory).
    # Per the Cryptol source (GaloisInc/cryptol,
    # REPL/Haskeline.hs, setHistoryFile), the
    # Cryptol REPL history file is the home
    # directory plus .cryptol_history, so a
    # connection string or an API key
    # assignment typed at the Cryptol prompt
    # leaves the credential there. The
    # (".cryptol_history", ...) EXPECTED
    # pairs are added with this target because
    # the file name is unique to Cryptol.
    (root / ".cryptol_history").write_text(
        'dsn = "postgres://appuser:'
        + DUMMIES["cryptol_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["cryptol_history_api_key"]
        + '"\n'
        "double x = x + x\n",
        encoding="utf-8")
    # --- psci-history (psci-history):
    # ~/.local/share/purescript/psci_history
    # (XDG data directory).
    # Per the PureScript source
    # (purescript/purescript,
    # Interactive/IO.hs, getHistoryFilename),
    # the psci REPL history file for new
    # installs is psci_history under the XDG
    # data directory for purescript, so a
    # connection string or an API key
    # assignment typed at the psci prompt
    # leaves the credential there. The
    # ("psci_history", ...) EXPECTED pairs
    # are added with this target because the
    # file name is unique to psci.
    _psci_dir = root / ".local" / "share" / "purescript"
    _psci_dir.mkdir(parents=True, exist_ok=True)
    (_psci_dir / "psci_history").write_text(
        'dsn = "postgres://appuser:'
        + DUMMIES["psci_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["psci_history_api_key"]
        + '"\n'
        "double x = x + x\n",
        encoding="utf-8")
    # --- nickel-history (nickel-history):
    # ~/.nickel_history
    # Per the Nickel source
    # (nickel-lang/nickel, cli/src/repl.rs),
    # the REPL history file defaults to
    # .nickel_history in the home directory,
    # so a connection string or an API key
    # assignment typed at the Nickel prompt
    # leaves the credential there. The
    # (".nickel_history", ...) EXPECTED pairs
    # are added with this target because the
    # file name is unique to Nickel.
    (root / ".nickel_history").write_text(
        'let dsn = "postgres://appuser:'
        + DUMMIES["nickel_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["nickel_history_api_key"]
        + '"\n'
        "let double = fun x => x + x in double 21\n",
        encoding="utf-8")
    # --- fennel-history (fennel-history):
    # ~/.fennel_history
    # Per Fennel's official setup
    # documentation, the REPL history can be
    # persisted with the histfile
    # "~/.fennel_history" (the documented
    # example filename), so a connection
    # string or an API key token typed at the
    # Fennel prompt leaves the credential
    # there. The (".fennel_history", ...)
    # EXPECTED pairs are added with this
    # target because the file name is unique
    # to Fennel.
    (root / ".fennel_history").write_text(
        '(local dsn "postgres://appuser:'
        + DUMMIES["fennel_history_uri_password"]
        + '@db.example.invalid:5432/app")\n'
        '(local api-key "'
        + DUMMIES["fennel_history_openai_key"]
        + '")\n'
        "(fn double [x] (+ x x))\n",
        encoding="utf-8")
    # --- cri-history (cri-history):
    # ~/.cri_history
    # Per the chrome-remote-interface
    # source (bin/client.js), the inspect
    # REPL keeps its history in
    # ~/.cri_history, so a connection
    # string or an API key assignment
    # typed at that prompt leaves the
    # credential there. The
    # (".cri_history", ...) EXPECTED
    # pairs are added with this target
    # because the file name is unique
    # to chrome-remote-interface.
    (root / ".cri_history").write_text(
        'const dsn = "postgres://appuser:'
        + DUMMIES["cri_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'const api_key = "'
        + DUMMIES["cri_history_api_key"]
        + '";\n'
        "console.log('hello');\n",
        encoding="utf-8")
    # --- radare2-history (radare2-history):
    # ~/.cache/radare2/history and
    # ~/.config/radare2/history.
    # Per the radare2 source
    # (libr/main/radare2.c), R2_HISTORY is
    # ${XDG_CACHE_HOME:=~/.cache}/radare2/history
    # and the file is loaded/saved via
    # r_line_hist_load / r_line_hist_save, so a
    # shell-escape curl with a Bearer header, a
    # connection string, or an API key
    # assignment typed at the r2 prompt leaves
    # the credential there. The ("history", ...)
    # EXPECTED pairs are shared with earlier
    # "history"-basename targets; the
    # bearer_token pair is added with this
    # target if not already present.
    (root / ".cache" / "radare2").mkdir(parents=True, exist_ok=True)
    (root / ".cache" / "radare2" / "history").write_text(
        '#!pipe curl -H "Authorization: Bearer '
        + DUMMIES["radare2_history_bearer"]
        + '" https://example.invalid\n'
        "e postgres://appuser:"
        + DUMMIES["radare2_history_uri_password"]
        + "@db.example.invalid:5432/app\n"
        "aaa\n",
        encoding="utf-8")
    (root / ".config" / "radare2").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "radare2" / "history").write_text(
        'api_key = "'
        + DUMMIES["radare2_history_api_key"]
        + '"\n'
        "afl\n",
        encoding="utf-8")
    # --- http-prompt-history (http-prompt-history):
    # ~/.local/share/http-prompt/history.
    # Per the http-prompt source, the
    # prompt_toolkit FileHistory lives there and
    # stores each entered string verbatim on
    # '+'-prefixed lines, so a Bearer header or
    # an API-key header typed at the prompt
    # leaves the credential in plaintext there.
    # (The ("history", ...) EXPECTED pairs are
    # already covered by the other history
    # targets that use the same file name.)
    _http_prompt_lines = (
        '+Authorization: Bearer '
        + DUMMIES["http_prompt_history_bearer"]
        + '\n'
        '+X-Api-Key:'
        + DUMMIES["http_prompt_history_api_key"]
        + '\n'
        '+GET /users\n'
    )
    _http_prompt_dir = root / ".local" / "share" / "http-prompt"
    _http_prompt_dir.mkdir(parents=True, exist_ok=True)
    (_http_prompt_dir / "history").write_text(
        _http_prompt_lines, encoding="utf-8")
    # --- frida-history (frida-history):
    # ~/.local/state/frida/history (current) and
    # ~/.frida/history (legacy, pre-16.6).
    # Per issue #71 and the frida-tools source,
    # the REPL saves its readline history there
    # verbatim, so an API key or connection
    # string typed at the REPL prompt leaves
    # the credential in plaintext there. (The
    # ("history", ...) EXPECTED pairs are already
    # covered by the other history targets that
    # use the same file name.)
    _frida_lines = (
        'const apiKey = "'
        + DUMMIES["frida_history_api_key"]
        + '";\n'
        'const conn = "postgres://appuser:'
        + DUMMIES["frida_history_uri_password"]
        + '@db.example.invalid:5432/app";\n'
        'Java.perform(function () { console.log("hi"); });\n'
    )
    _frida_dir = root / ".local" / "state" / "frida"
    _frida_dir.mkdir(parents=True, exist_ok=True)
    (_frida_dir / "history").write_text(
        _frida_lines, encoding="utf-8")
    _frida_legacy_dir = root / ".frida"
    _frida_legacy_dir.mkdir(parents=True, exist_ok=True)
    (_frida_legacy_dir / "history").write_text(
        _frida_lines, encoding="utf-8")
    # --- murex-history (murex-history):
    # ~/.murex_history (code default) and
    # ~/.murex.history (documented spelling).
    # Per issue #76, each item is a JSON line.
    (root / ".murex_history").write_text(
        '{"Index":0,"DateTime":"2026-01-01T00:00:00Z","Block":"export EXAMPLE_API_KEY='
        + DUMMIES["murex_history_api_key"]
        + '"}\n'
        '{"Index":1,"DateTime":"2026-01-01T00:01:00Z","Block":"curl postgres://appuser:'
        + DUMMIES["murex_history_uri_password"]
        + '@db.example.invalid:5432/app"}\n'
        '{"Index":2,"DateTime":"2026-01-01T00:02:00Z","Block":"ls -la"}\n',
        encoding="utf-8")
    (root / ".murex.history").write_text(
        '{"Index":0,"DateTime":"2026-01-01T00:00:00Z","Block":"export EXAMPLE_API_KEY='
        + DUMMIES["murex_history_api_key"]
        + '"}\n'
        '{"Index":1,"DateTime":"2026-01-01T00:01:00Z","Block":"curl postgres://appuser:'
        + DUMMIES["murex_history_uri_password"]
        + '@db.example.invalid:5432/app"}\n'
        '{"Index":2,"DateTime":"2026-01-01T00:02:00Z","Block":"ls -la"}\n',
        encoding="utf-8")
    # --- ysqlsh-history (ysqlsh-history):
    # ~/.ysqlsh_history. Per issue #77, ysqlsh
    # keeps its own history separate from psql.
    (root / ".ysqlsh_history").write_text(
        "ALTER USER app WITH PASSWORD '"
        + DUMMIES["ysqlsh_history_password"]
        + "';\n"
        "\\connect postgresql://appuser:"
        + DUMMIES["ysqlsh_history_uri_password"]
        + "@db.example.invalid:5433/app\n"
        "SELECT 1;\n",
        encoding="utf-8")
    # --- lua-history (lua-history):
    # ~/.lua_history (home directory).
    # Per the Lua source (src/lua.c), the
    # standalone interpreter defines
    # LUA_HISTORY as ~/.lua_history and
    # loads/saves it via readline when built
    # with LUA_USE_READLINE, so a connection
    # string or an API key assignment typed
    # at the Lua prompt leaves the credential
    # there. The (".lua_history", ...)
    # EXPECTED pairs are added with this
    # target because the file name is unique
    # to Lua.
    (root / ".lua_history").write_text(
        'local dsn = "postgres://appuser:'
        + DUMMIES["lua_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["lua_history_api_key"]
        + '"\n'
        "print(1 + 2)\n",
        encoding="utf-8")
    # --- bash-history (bash-history):
    # ~/.bash_history
    # Per the GNU Bash Reference Manual, Bash keeps its
    # command history in the file named by HISTFILE,
    # which defaults to ~/.bash_history, so a connection
    # string or an API key typed at the Bash prompt
    # leaves the credential there.
    (root / ".bash_history").write_text(
        'export DATABASE_URL=postgres://user:'
        + DUMMIES["bash_history_uri_password"]
        + '@db.example.invalid:5432/app\n'
        'export API_KEY="'
        + DUMMIES["bash_history_api_key"]
        + '"\n'
        "ls\n",
        encoding="utf-8",
    )
    # --- zsh-history (zsh-history):
    # ~/.zsh_history
    # Per the zsh documentation, zsh saves its command
    # history to HISTFILE, which defaults to
    # $ZDOTDIR/.zsh_history (ZDOTDIR defaults to $HOME),
    # so a connection string or an API key typed at the
    # zsh prompt leaves the credential there. The API
    # key line below uses the EXTENDED_HISTORY
    # ': <begin>:<elapsed>;' prefix format.
    (root / ".zsh_history").write_text(
        'export DATABASE_URL=postgres://user:'
        + DUMMIES["zsh_history_uri_password"]
        + '@db.example.invalid:5432/app\n'
        ': 1734000001:0;export API_KEY="'
        + DUMMIES["zsh_history_api_key"]
        + '"\n'
        "ls\n",
        encoding="utf-8",
    )
    # --- xonsh-history (xonsh-history):
    # ~/.local/share/xonsh/history_json/xonsh-*.json and
    # ~/.local/share/xonsh/xonsh-history.sqlite
    # Per the xonsh documentation, xonsh keeps its
    # command history under $XONSH_DATA_DIR (default
    # ~/.local/share/xonsh): the JSON backend stores
    # per-session files under history_json/, and the
    # SQLite backend stores xonsh-history.sqlite, so a
    # connection string or an API key typed at the
    # xonsh prompt leaves the credential there.
    _xodir = root / ".local" / "share" / "xonsh"
    _xojdir = _xodir / "history_json"
    _xojdir.mkdir(parents=True, exist_ok=True)
    _xolines = (
        'DATABASE_URL = "postgres://user:'
        + DUMMIES["xonsh_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'API_KEY = "'
        + DUMMIES["xonsh_history_api_key"]
        + '"\n'
        "ls\n"
    )
    (_xojdir / "xonsh-fixture0000.json").write_text(_xolines, encoding="utf-8")
    (_xodir / "xonsh-history.sqlite").write_text(_xolines, encoding="utf-8")
    # --- powershell-history (powershell-history):
    # ~/.local/share/powershell/PSReadLine/ConsoleHost_history.txt
    # Per Microsoft's PowerShell documentation,
    # PSReadLine saves the interactive command
    # history to ConsoleHost_history.txt under
    # ~/.local/share/powershell/PSReadLine on Linux
    # and macOS, so a connection string or an API
    # key typed at the PowerShell prompt leaves the
    # credential there.
    _psdir = (root / ".local" / "share" / "powershell"
              / "PSReadLine")
    _psdir.mkdir(parents=True, exist_ok=True)
    (_psdir / "ConsoleHost_history.txt").write_text(
        '$env:DATABASE_URL = "postgres://user:'
        + DUMMIES["powershell_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        '$ApiKey = "'
        + DUMMIES["powershell_history_api_key"]
        + '"\n'
        "Get-ChildItem\n",
        encoding="utf-8",
    )
    # --- ipython-history (ipython-history):
    # ~/.ipython/profile_default/history.sqlite
    # Per IPython's HistoryAccessor, the history
    # database defaults to history.sqlite in the
    # profile directory (profile_default), so a
    # connection string or an API key typed at the
    # IPython prompt leaves the credential there.
    _ipydir = root / ".ipython" / "profile_default"
    _ipydir.mkdir(parents=True, exist_ok=True)
    (_ipydir / "history.sqlite").write_text(
        'psycopg2.connect("postgres://user:'
        + DUMMIES["ipython_history_uri_password"]
        + '@db.example.invalid:5432/app")\n'
        'API_KEY = "'
        + DUMMIES["ipython_history_api_key"]
        + '"\n'
        "ls\n",
        encoding="utf-8",
    )
    # --- gdb-history (gdb-history):
    # ~/.gdb_history
    # Per the GDB User Manual's Command History
    # section, GDB's history file defaults to
    # ~/.gdb_history (GDBHISTFILE), so a
    # connection string or an API key assignment
    # typed in a GDB session leaves the
    # credential in plaintext there.
    _hist = root / ".gdb_history"
    _hist.write_text(
        'conn = "mysql://tracefixture:'
        + DUMMIES["gdb_history_uri_password"]
        + '@db.example.invalid:3306/app"\n'
        'API_KEY = "'
        + DUMMIES["gdb_history_api_key"]
        + '"\n'
        "print(1 + 1)\n",
        encoding="utf-8",
    )
    # --- octave-history (octave-history):
    # ~/.octave_hist
    # Per the Octave quick reference card, the
    # history command writes the session history
    # to ~/.octave_hist by default, so a
    # connection string or an API key assignment
    # typed at the Octave prompt leaves the
    # credential in plaintext there.
    _hist = root / ".octave_hist"
    _hist.write_text(
        'conn = "mysql://tracefixture:'
        + DUMMIES["octave_history_uri_password"]
        + '@db.example.invalid:3306/app";\n'
        'API_KEY = "'
        + DUMMIES["octave_history_api_key"]
        + '";\n'
        "x = 1 + 1;\n",
        encoding="utf-8",
    )
    # --- ghci-history (ghci-history):
    # ~/.ghc/ghci_history and
    # ~/.local/share/ghc/ghci_history
    # Per the GHC User's Guide, GHCi keeps its
    # global history in ~/.ghc/ghci_history, or in
    # $XDG_DATA_HOME/ghc/ghci_history on newer GHC,
    # so a connection string or an API key binding
    # typed at the prompt leaves the credential in
    # plaintext there.
    for _hist in (root / ".ghc" / "ghci_history",
                  root / ".local" / "share" / "ghc" / "ghci_history"):
        _hist.parent.mkdir(parents=True, exist_ok=True)
        _hist.write_text(
            'dsn = "mysql://tracefixture:'
            + DUMMIES["ghci_history_uri_password"]
            + '@db.example.invalid:3306/app"\n'
            'api_key = "'
            + DUMMIES["ghci_history_api_key"]
            + '"\n'
            "1 + 1\n",
            encoding="utf-8",
        )
    # --- groovysh-history (groovysh-history):
    # ~/.groovy/groovysh.history and
    # ~/.groovy/groovysh_history
    # Per the Groovy documentation's groovysh
    # chapter, the shell stores its edit-line
    # history as state under ~/.groovy, so a
    # connection string or an API key assignment
    # typed at the prompt leaves the credential
    # in plaintext there.
    for _hist in (root / ".groovy" / "groovysh.history",
                  root / ".groovy" / "groovysh_history"):
        _hist.parent.mkdir(parents=True, exist_ok=True)
        _hist.write_text(
            'dsn = "mysql://tracefixture:'
            + DUMMIES["groovysh_history_uri_password"]
            + '@db.example.invalid:3306/app"\n'
            'api_key = "'
            + DUMMIES["groovysh_history_api_key"]
            + '"\n'
            "1 + 1\n",
            encoding="utf-8",
        )
    # --- php-history (php-history): ~/.php_history
    # Per the PHP manual, the interactive shell
    # (php -a) saves its history verbatim to
    # ~/.php_history, so a connection string or an
    # API key assignment typed at the PHP prompt
    # leaves the credential in plaintext there.
    (root / ".php_history").write_text(
        '$dsn = "mysql://tracefixture:'
        + DUMMIES["php_history_uri_password"]
        + '@db.example.invalid:3306/app";\n'
        '$api_key = "'
        + DUMMIES["php_history_api_key"]
        + '";\n'
        "echo 1 + 1;\n",
        encoding="utf-8",
    )
    # --- r-history (r-history): ~/.Rhistory
    # Per the R documentation, the readline history
    # mechanism saves session commands verbatim to the
    # file named by R_HISTFILE (default ".Rhistory"),
    # so a connection string or an API key assignment
    # typed at the R prompt leaves the credential in
    # plaintext there.
    (root / ".Rhistory").write_text(
        'conn <- "postgres://tracefixture:'
        + DUMMIES["r_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'API_KEY = "'
        + DUMMIES["r_history_api_key"]
        + '"\n'
        "1 + 1\n",
        encoding="utf-8",
    )
    # --- radian-history (radian-history):
    # ~/.radian_history
    # Per radian's README (randy3k/radian), the
    # option radian.global_history_file defaults
    # to "~/.radian_history", where radian saves
    # the R commands entered at its prompt in
    # plaintext as entered. A connection string
    # with an embedded password in a string
    # literal, or an API key assignment typed at
    # the radian prompt, therefore leaves the
    # credential in plaintext there.
    _radian_lines = (
        'url <- "postgres://tracefixture:'
        + DUMMIES["radian_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["radian_history_api_key"]
        + '"\n'
        "x <- 1:10\n"
    )
    (root / ".radian_history").write_text(
        _radian_lines, encoding="utf-8")
    # --- croissant-history (croissant-history):
    # ~/.croissant_history and ~/.croissant_debugger_history
    # Per Croissant's README (giann/croissant),
    # Croissant manages two history files: one for
    # the REPL (~/.croissant_history) and one for
    # the debugger (~/.croissant_debugger_history),
    # where Lua lines entered at the prompt are
    # saved as entered. A connection string with an
    # embedded password in a string literal, or an
    # API key assignment typed at the prompt,
    # therefore leaves the credential in plaintext
    # there.
    _croissant_lines = (
        'url = "postgres://tracefixture:'
        + DUMMIES["croissant_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["croissant_history_api_key"]
        + '"\n'
        "for i=1,10 do print(i) end\n"
    )
    (root / ".croissant_history").write_text(
        _croissant_lines, encoding="utf-8")
    _croissant_debugger_lines = (
        'url = "postgres://tracefixture:'
        + DUMMIES["croissant_debugger_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        "local x = 42\n"
    )
    (root / ".croissant_debugger_history").write_text(
        _croissant_debugger_lines, encoding="utf-8")
    # --- quagga-vtysh-history (quagga-vtysh-history):
    # ~/.history_quagga
    # Per the Quagga source (Quagga/quagga),
    # vtysh/vtysh_main.c sets up the vtysh
    # readline history file as
    # ~/.history_quagga, where commands
    # entered at the vtysh prompt are saved
    # as entered. A BGP neighbor password
    # command or an enable password command
    # typed in a session therefore leaves
    # the secret in plaintext there.
    _quagga_vtysh_lines = (
        "neighbor 192.0.2.1 password "
        + DUMMIES["quagga_vtysh_history_neighbor_password"]
        + "\n"
        "enable password "
        + DUMMIES["quagga_vtysh_history_enable_password"]
        + "\n"
        "show ip bgp summary\n"
    )
    (root / ".history_quagga").write_text(
        _quagga_vtysh_lines, encoding="utf-8")
    # --- vtysh-history (vtysh-history):
    # ~/.history_frr
    # Per the FRRouting source (FRRouting/frr),
    # vtysh/vtysh_main.c sets up the vtysh readline
    # history file as ~/.history_frr by default,
    # where commands entered at the vtysh prompt
    # are saved as entered. A BGP neighbor password
    # command or an enable password command typed
    # in a session therefore leaves the secret in
    # plaintext there.
    _vtysh_lines = (
        "neighbor 192.0.2.1 password "
        + DUMMIES["vtysh_history_neighbor_password"]
        + "\n"
        "enable password "
        + DUMMIES["vtysh_history_enable_password"]
        + "\n"
        "show ip bgp summary\n"
    )
    (root / ".history_frr").write_text(
        _vtysh_lines, encoding="utf-8")
    # --- j-history (j-history):
    # ~/.jhistory
    # Per the J Wiki guide "Guides/jconsole",
    # Unix jconsole loads its input history from
    # ~/.jhistory at startup and appends the new
    # input lines to that plain text file on
    # exit, so a connection URL typed in a
    # session leaves the secret in plaintext
    # there.
    _j_lines = (
        "dbconn =: 'postgres://tracefixture:"
        + DUMMIES["j_history_conn_password"]
        + "@db.example.invalid:5432/app'\n"
        'api_key = "'
        + DUMMIES["j_history_api_key"]
        + '"\n'
        "+/ 1 2 3\n"
    )
    (root / ".jhistory").write_text(
        _j_lines, encoding="utf-8")
    # --- ansible-console-history (ansible-console-history):
    # ~/.ansible-console_history
    # Per the ansible/ansible source
    # (lib/ansible/cli/console.py), ansible-console
    # reads and writes its readline history at
    # ~/.ansible-console_history, so an ad-hoc
    # command typed in a session leaves any
    # embedded secret in plaintext there.
    _ac_lines = (
        'all -m shell -a "psql postgres://tracefixture:'
        + DUMMIES["ansible_console_history_conn_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["ansible_console_history_api_key"]
        + '"\n'
        "all -m ping\n"
    )
    (root / ".ansible-console_history").write_text(
        _ac_lines, encoding="utf-8")
    # --- julia-history (julia-history): ~/.julia/logs/repl_history.jl
    # Per the Julia REPL documentation, all executed
    # commands are logged to ~/.julia/logs/repl_history.jl
    # verbatim (with a timestamp and mode header), so a
    # connection string or an API key assignment typed at
    # the REPL leaves the credential in plaintext there.
    julia_logs = root / ".julia" / "logs"
    julia_logs.mkdir(parents=True, exist_ok=True)
    (julia_logs / "repl_history.jl").write_text(
        "# time: 2026-01-01T00:00:00.000\n"
        "# mode: julia\n"
        "\tconn = \"postgres://tracefixture:"
        + DUMMIES["julia_history_uri_password"]
        + "@db.example.invalid:5432/app\"\n"
        "\tAPI_KEY = \""
        + DUMMIES["julia_history_api_key"]
        + "\"\n"
        "\t1 + 1\n",
        encoding="utf-8",
    )
    # --- irb-history (irb-history): ~/.irb_history
    # Per the Ruby IRB documentation, IRB stores
    # input commands by default in ~/.irb_history
    # with inputs stored verbatim, so a connection
    # string or an API key assignment typed at IRB
    # leaves the credential in plaintext there.
    (root / ".irb_history").write_text(
        "conn = 'postgres://tracefixture:"
        + DUMMIES["irb_history_uri_password"]
        + "@db.example.invalid:5432/app'\n"
        "API_KEY = '"
        + DUMMIES["irb_history_api_key"]
        + "'\n"
        "1 + 1\n",
        encoding="utf-8",
    )
    # --- psql (psql): ~/.psql_history
    # Per PostgreSQL's official psql documentation,
    # the history list is stored in ~/.psql_history
    # by default and every interactive line is
    # saved verbatim, so a \\connect line with an
    # embedded credential leaves the password in
    # plaintext there.
    (root / ".psql_history").write_text(
        '\\connect postgresql://tracefixture:'
        + DUMMIES["psql_uri_password"]
        + '@db.example.invalid:5432/app\n',
        encoding="utf-8",
    )
    # --- redis-cli (redis-cli): ~/.rediscli_history
    # Per the official Redis CLI documentation, the
    # interactive command history is preserved in
    # ~/.rediscli_history and commands are stored
    # verbatim, so an AUTH line leaves the server
    # password in plain text there.
    (root / ".rediscli_history").write_text(
        'AUTH default '
        + DUMMIES["rediscli_auth_password"]
        + '\n',
        encoding="utf-8",
    )
    # --- sybase-isql-history (sybase-isql-history): ~/.sybase/isql/isqlCmdHistory.log
    # Per the SAP/Sybase ASE isql documentation,
    # with history persistence the default UNIX
    # history log is $HOME/.sybase/isql/isqlCmdHistory.log;
    # commands are stored verbatim, so a CREATE LOGIN
    # ... WITH PASSWORD line leaves the login
    # password there in plaintext.
    (root / ".sybase" / "isql").mkdir(parents=True, exist_ok=True)
    (root / ".sybase" / "isql" / "isqlCmdHistory.log").write_text(
        "create login app with password = '"
        + DUMMIES["sybase_isql_history_password"]
        + "'\n"
        "select 1\n",
        encoding="utf-8",
    )
    # Windows default from the same documentation:
    # %APPDATA%\Sybase\isql\isqlCmdHistory.log
    (root / "AppData" / "Roaming" / "Sybase" / "isql").mkdir(parents=True, exist_ok=True)
    (root / "AppData" / "Roaming" / "Sybase" / "isql" / "isqlCmdHistory.log").write_text(
        "create login app with password = '"
        + DUMMIES["sybase_isql_history_password"]
        + "'\n"
        "select 1\n",
        encoding="utf-8",
    )
    # --- tclsh-history (tclsh-history): ~/.tclsh-history
    # Per the tclreadline man page, the default history
    # file is ~/.tclsh-history; commands are read from it
    # on startup and the readline history is written to it
    # on exit, verbatim, so a set db-password "..." line
    # leaves the secret there in plaintext.
    (root / ".tclsh-history").write_text(
        "set db-password \"" + DUMMIES["tclsh_history_password"] + "\"\n"
        "puts \"hello\"\n",
        encoding="utf-8",
    )
    # --- gnuplot-history (gnuplot-history): ~/.local/state/gnuplot_history and ~/.gnuplot_history
    # Per the gnuplot manual and the 5.4.6 release
    # notes, session command history is saved to
    # $XDG_STATE_HOME/gnuplot_history (XDG_STATE_HOME
    # defaults to ~/.local/state), falling back to
    # ~/.gnuplot_history as in previous versions;
    # commands are stored verbatim, so a
    # password = "..." line leaves the secret there
    # in plaintext.
    (root / ".local" / "state").mkdir(parents=True, exist_ok=True)
    (root / ".local" / "state" / "gnuplot_history").write_text(
        "password = \"" + DUMMIES["gnuplot_history_password"] + "\"\n"
        "plot sin(x)\n",
        encoding="utf-8",
    )
    (root / ".gnuplot_history").write_text(
        "password = \"" + DUMMIES["gnuplot_history_password"] + "\"\n"
        "plot sin(x)\n",
        encoding="utf-8",
    )
    # --- xmaxima-history (xmaxima-history): ~/.config/maxima/xmaxima_history and ~/.xmaxima_history
    # Per the Maxima manual (Runtime Environment) and
    # the maxima(1) man page, Xmaxima saves the history
    # of the last 200 commands in xmaxima_history under
    # the maxima sub-directory of the local config dir
    # (usually ~/.config), falling back to
    # ~/.xmaxima_history in the home directory; commands
    # are stored verbatim, so a password: "..."; line
    # leaves the secret there in plaintext.
    (root / ".config" / "maxima").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "maxima" / "xmaxima_history").write_text(
        "password: \"" + DUMMIES["xmaxima_history_password"] + "\";\n"
        "print(\"hello\");\n",
        encoding="utf-8",
    )
    (root / ".xmaxima_history").write_text(
        "password: \"" + DUMMIES["xmaxima_history_password"] + "\";\n"
        "print(\"hello\");\n",
        encoding="utf-8",
    )
    # --- henplus-history (henplus-history): ~/.henplus/history
    # Per the HenPlus source (HenPlus.java),
    # HENPLUSDIR is ".henplus" and HISTORY_NAME is
    # "history", with the config dir defaulting to
    # the user home; commands are stored verbatim,
    # so an ALTER LOGIN ... PASSWORD line leaves
    # the account password there in plaintext.
    (root / ".henplus").mkdir(parents=True, exist_ok=True)
    (root / ".henplus" / "history").write_text(
        "ALTER LOGIN app WITH PASSWORD = '"
        + DUMMIES["henplus_history_password"]
        + "';\n"
        "SELECT 1;\n",
        encoding="utf-8",
    )
    # --- valkey-history (valkey-history): ~/.valkeycli_history
    # Per the official Valkey CLI documentation,
    # the command history is preserved between
    # restarts in $HOME/.valkeycli_history; an AUTH
    # command typed in a session leaves the server
    # password there in plaintext.
    (root / ".valkeycli_history").write_text(
        "AUTH default " + DUMMIES["valkey_history_password"] + "\n"
        "PING\n",
        encoding="utf-8",
    )
    # --- iredis-history (iredis-history): ~/.iredis_history
    # Per the IRedis default config, history_location
    # defaults to ~/.iredis_history and commands are
    # stored verbatim, so an AUTH line leaves the
    # server password in plain text there.
    (root / ".iredis_history").write_text(
        'AUTH default '
        + DUMMIES["iredis_history_password"]
        + '\n',
        encoding="utf-8",
    )
    # --- arangosh-history (arangosh-history): ~/.arangosh.history
    # Per the ArangoDB user-management documentation,
    # users.save('user', 'password') may store the
    # password literally in ArangoShell's history,
    # which arangosh persists as ~/.arangosh.history.
    (root / ".arangosh.history").write_text(
        "users.save('fixtureuser', '"
        + DUMMIES["arangosh_history_password"]
        + "');\n",
        encoding="utf-8",
    )
    # --- code-server (code-server): ~/.config/code-server/config.yaml
    # Per code-server's official FAQ, the first start
    # writes config.yaml with a plaintext password line
    # holding the generated login password.
    code_server_dir = root / ".config" / "code-server"
    code_server_dir.mkdir(parents=True, exist_ok=True)
    (code_server_dir / "config.yaml").write_text(
        "bind-addr: 127.0.0.1:8080\n"
        "auth: password\n"
        "password: "
        + DUMMIES["code_server_password"]
        + "\n"
        "cert: false\n",
        encoding="utf-8",
    )
    # --- bazaar (bazaar): ~/.bazaar/authentication.conf
    # Per the Bazaar documentation, authentication.conf
    # describes credential information for remote
    # servers and a section may define a password entry
    # stored in plaintext by default.
    (root / ".bazaar").mkdir(parents=True, exist_ok=True)
    (root / ".bazaar" / "authentication.conf").write_text(
        "[myprojects]\n"
        "scheme=ftp\n"
        "host=host.example.org\n"
        "user=fixtureuser\n"
        "password=" + DUMMIES["bazaar_password"] + "\n",
        encoding="utf-8",
    )
    # --- cvs (cvs): ~/.cvspass
    # Per the CVS manual (1.11.23, section 2.9.3),
    # `cvs login` permanently records the pserver
    # password in $HOME/.cvspass, one repository per
    # line, in a trivial encoding of the cleartext
    # prefixed with the letter A. Both the current
    # "/1 "-prefixed line format and the older format
    # without the version prefix are planted.
    (root / ".cvspass").write_text(
        "/1 :pserver:fixtureuser@cvs.example.org:/usr/local/cvsroot A"
        + DUMMIES["cvs_password"] + "\n"
        ":pserver:fixtureuser@cvs.example.org:/usr/local/cvsroot A"
        + DUMMIES["cvs_password"] + "\n",
        encoding="utf-8",
    )
    # --- flexget (flexget): ~/.flexget/config.yml and
    # ~/.config/flexget/config.yml
    # Per the FlexGet documentation, FlexGet reads
    # its YAML config from ~/.flexget/config.yml or
    # ~/.config/flexget/config.yml, and download
    # plugins take their service passwords (here
    # the transmission plugin password) in plain
    # text in that file.
    _flexget_body = (
        "tasks:\n"
        "  tv_task:\n"
        "    transmission:\n"
        "      username: fixtureuser\n"
        "      password: " + DUMMIES["flexget_password"] + "\n"
    )
    (root / ".flexget").mkdir(parents=True, exist_ok=True)
    (root / ".flexget" / "config.yml").write_text(
        _flexget_body,
        encoding="utf-8",
    )
    (root / ".config" / "flexget").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "flexget" / "config.yml").write_text(
        _flexget_body,
        encoding="utf-8",
    )
    # --- duckdb (duckdb): ~/.duckdb_history
    # Per DuckDB's official CLI documentation, the
    # CLI reads and writes ~/.duckdb_history in the
    # user's home directory; history lines are stored
    # verbatim, so an ATTACH line with an embedded
    # credential leaves the password in plaintext.
    (root / ".duckdb_history").write_text(
        "ATTACH 'postgres://fixtureuser:"
        + DUMMIES["duckdb_uri_password"]
        + "@host.example.org:5432/db' AS pg (TYPE postgres);\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- mysql-history (mysql-history): ~/.mysql_history
    # Per MySQL's official mysql client logging
    # documentation, on Unix the client writes
    # interactively executed statements to
    # ~/.mysql_history by default, and statements
    # containing passwords may be written to it.
    (root / ".mysql_history").write_text(
        "CREATE USER 'fixture'@'localhost' IDENTIFIED BY '"
        + DUMMIES["mysql_history_password"]
        + "';\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- snowsql (snowsql): ~/.snowsql/config
    # Per Snowflake's official SnowSQL documentation,
    # the config file lives by default in ~/.snowsql/
    # and the password option in the [connections]
    # section stores the connection password in
    # plaintext.
    (root / ".snowsql").mkdir(parents=True, exist_ok=True)
    (root / ".snowsql" / "config").write_text(
        "[connections]\n"
        "accountname = fixture\n"
        "username = fixture\n"
        "password = "
        + DUMMIES["snowsql_password"]
        + "\n",
        encoding="utf-8",
    )
    # --- snowsql-history (snowsql-history): ~/.snowsql/history
    # Per the SnowSQL documentation, the interactive
    # command line history file is named history and is
    # located in ~/.snowsql/, and CREATE USER ... PASSWORD
    # = '...' statements typed in a session leave the
    # password there in plaintext.
    (root / ".snowsql").mkdir(parents=True, exist_ok=True)
    (root / ".snowsql" / "history").write_text(
        "CREATE USER fixture PASSWORD = '"
        + DUMMIES["snowsql_history_password"]
        + "';\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- mariadb-history (mariadb-history): ~/.mariadb_history
    # Per the MariaDB client manual, on Unix the client
    # writes executed statements to ~/.mariadb_history by
    # default, and statements containing passwords may be
    # written to it.
    (root / ".mariadb_history").write_text(
        "CREATE USER 'fixture'@'localhost' IDENTIFIED BY '"
        + DUMMIES["mariadb_history_password"]
        + "';\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- clickhouse-history (clickhouse-history): ~/.clickhouse-client-history
    # Per the ClickHouse client documentation, the client
    # writes its command history to ~/.clickhouse-client-history
    # by default, and CREATE USER ... IDENTIFIED ... BY
    # statements typed in a session leave the password there.
    (root / ".clickhouse-client-history").write_text(
        "CREATE USER fixture IDENTIFIED WITH sha256_password BY '"
        + DUMMIES["clickhouse_history_password"]
        + "';\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- cqlsh-history (cqlsh-history): ~/.cassandra/cqlsh_history
    # Per the DataStax / Apache Cassandra cqlsh
    # documentation, the client appends its command
    # history in plaintext to ~/.cassandra/cqlsh_history
    # by default, and CREATE ROLE ... WITH PASSWORD =
    # statements typed in a session leave the password
    # there.
    (root / ".cassandra").mkdir(parents=True, exist_ok=True)
    (root / ".cassandra" / "cqlsh_history").write_text(
        "CREATE ROLE fixture WITH PASSWORD = '"
        + DUMMIES["cqlsh_history_password"]
        + "' AND LOGIN = true;\n"
        "SELECT * FROM system.local;\n",
        encoding="utf-8",
    )
    # --- cypher-shell-history (cypher-shell-history): ~/.neo4j/.cypher_shell_history
    # Per the Neo4j Operations Manual, cypher-shell saves
    # its statement history by default to
    # ~/.neo4j/.cypher_shell_history, and the Cypher Manual
    # documents CREATE USER ... SET PASSWORD '...' with a
    # plaintext string literal.
    (root / ".neo4j").mkdir(parents=True, exist_ok=True)
    (root / ".neo4j" / ".cypher_shell_history").write_text(
        "CREATE USER fixture SET PASSWORD '"
        + DUMMIES["cypher_shell_history_password"]
        + "' CHANGE NOT REQUIRED;\n"
        "MATCH (n) RETURN n;\n",
        encoding="utf-8",
    )
    # --- sqlline-history (sqlline-history): ~/.sqlline/history
    # Per the SQLLine manual, !connect takes the JDBC
    # URL followed by the username and password, and the
    # history file defaults to ~/.sqlline/history.
    (root / ".sqlline").mkdir(parents=True, exist_ok=True)
    (root / ".sqlline" / "history").write_text(
        "!connect jdbc:oracle:thin:@localhost:1521:mydb fixture "
        + DUMMIES["sqlline_history_password"]
        + "\n"
        "select * from dual;\n",
        encoding="utf-8",
    )
    # --- beeline-history (beeline-history): ~/.beeline/history
    # Per Apache Hive issue HIVE-13091, the Beeline
    # client logs the username and password from a
    # !connect command into ~/.beeline/history.
    (root / ".beeline").mkdir(parents=True, exist_ok=True)
    (root / ".beeline" / "history").write_text(
        "!connect jdbc:hive2://localhost:10000 fixture "
        + DUMMIES["beeline_history_password"]
        + "\n"
        "show tables;\n",
        encoding="utf-8",
    )
    # --- impala-shell: ~/.impalarc
    (root / ".impalarc").write_text(
        "[impala]\n"
        "ldap_password_cmd=echo -n "
        + DUMMIES["impala_ldap_password"]
        + "\n",
        encoding="utf-8",
    )
    impala_control = root / "impala-cat-control"
    impala_control.mkdir()
    (impala_control / ".impalarc").write_text(
        "[impala]\n"
        "ldap_password_cmd=cat /path/to/password-file\n",
        encoding="utf-8",
    )
    # --- vsql-history (vsql-history): ~/.vsql_history
    # Per the Vertica vsql documentation, command history
    # is automatically saved to ~/.vsql_history, and
    # CREATE USER ... IDENTIFIED BY statements typed in a
    # session leave the password there.
    (root / ".vsql_history").write_text(
        "CREATE USER fixture IDENTIFIED BY '"
        + DUMMIES["vsql_history_password"]
        + "';\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- cockroach-history (cockroach-history): ~/.cockroachsql_history
    # Per the CockroachDB source and cockroach sql
    # documentation, interactive command history is
    # saved to ~/.cockroachsql_history, and
    # CREATE USER ... WITH PASSWORD statements typed
    # in a session leave the password there.
    (root / ".cockroachsql_history").write_text(
        "CREATE USER fixture WITH PASSWORD '"
        + DUMMIES["cockroach_history_password"]
        + "';\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- trino-history (trino-history): ~/.trino_history
    # Per the Trino CLI documentation, the history file
    # defaults to ~/.trino_history, and CREATE CATALOG
    # ... WITH ("connection-password" = '...') statements
    # typed in a session leave the password there.
    (root / ".trino_history").write_text(
        "CREATE CATALOG fixture USING postgresql WITH "
        "(\"connection-url\" = 'jdbc:postgresql://db.example.invalid:5432/app', "
        "\"connection-password\" = '"
        + DUMMIES["trino_history_password"]
        + "');\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- presto-history (presto-history): ~/.presto_history
    # Per the Presto release notes (release 0.208), the
    # CLI history file defaults to ~/.presto_history
    # (PRESTO_HISTORY_FILE can override it), and CREATE
    # CATALOG ... WITH ("connection-password" = '...')
    # statements typed in a session leave the password
    # there.
    (root / ".presto_history").write_text(
        "CREATE CATALOG fixture USING postgresql WITH "
        "(\"connection-url\" = 'jdbc:postgresql://db.example.invalid:5432/app', "
        "\"connection-password\" = '"
        + DUMMIES["presto_history_password"]
        + "');\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- kotlin-history (kotlin-history):
    # ~/.kotlin_history
    # Per the Kotlin compiler source
    # (JetBrains/kotlin, ConsoleReplCommandReader.kt),
    # the kotlinc JVM REPL reader sets its JLine
    # FileHistory to ~/.kotlin_history, where lines
    # typed at the REPL prompt are saved as entered.
    # A password assignment or a JDBC URL with
    # embedded credentials typed in a session
    # therefore leaves the secret in plaintext there.
    _kotlin_lines = (
        "val dbPassword = \""
        + DUMMIES["kotlin_history_password"]
        + "\"\n"
        "val url = \"jdbc:postgresql://appuser:"
        + DUMMIES["kotlin_history_jdbc_password"]
        + "@db.example.com:5432/app\"\n"
        "val x = 5\n"
    )
    (root / ".kotlin_history").write_text(
        _kotlin_lines, encoding="utf-8")
    # --- scala-history (scala-history): ~/.scala_history
    # and ~/.dotty_history
    # Per the Scala 2 REPL source (FileBackedHistory) the
    # persistent history defaults to ~/.scala_history, and
    # the Scala 3 scala(1) man page lists ~/.dotty_history
    # as the history of lines entered in the REPL; a
    # val dbPassword = "..." line typed in a session
    # leaves the secret there.
    for _scala_hist in (".scala_history", ".dotty_history", ".scala_history_jline3"):
        (root / _scala_hist).write_text(
            "val dbPassword = \"" + DUMMIES["scala_history_password"] + "\"\n"
            "val greeting = \"hello\"\n",
            encoding="utf-8",
        )
    # --- clj-history (clj-history): ~/.clj_history
    # Per the official Clojure CLI reference, clj wraps
    # the REPL in rlwrap, which stores the wrapped
    # command's history in ~/.<command>_history, i.e.
    # ~/.clj_history; a (def db-password "...") line
    # typed in a session leaves the secret there.
    (root / ".clj_history").write_text(
        "(def db-password \"" + DUMMIES["clj_history_password"] + "\")\n"
        "(def greeting \"hello\")\n",
        encoding="utf-8",
    )
    # --- utop-history (utop-history): ~/.utop-history and
    # ~/.local/state/utop/utop-history
    # Per the utop documentation, the OCaml toplevel's
    # history is saved to ~/.utop-history (legacy) or to
    # $XDG_STATE_HOME/utop/utop-history in current
    # releases; a let db_password = "...";; phrase typed
    # in a session leaves the secret there.
    (root / ".utop-history").write_text(
        "let db_password = \"" + DUMMIES["utop_history_password"] + "\";;\n"
        "let greeting = \"hello\";;\n",
        encoding="utf-8",
    )
    utop_state = root / ".local" / "state" / "utop"
    utop_state.mkdir(parents=True, exist_ok=True)
    (utop_state / "utop-history").write_text(
        "let db_password = \"" + DUMMIES["utop_history_password"] + "\";;\n"
        "let greeting = \"hello\";;\n",
        encoding="utf-8",
    )
    # --- guile-history (guile-history): ~/.guile_history
    # Per the Guile Reference Manual, once (ice-9 readline)
    # is activated the interactive history is saved to
    # ~/.guile_history on quit; a (define db-password "...")
    # line typed in a session leaves the secret there.
    (root / ".guile_history").write_text(
        "(define db-password \"" + DUMMIES["guile_history_password"] + "\")\n"
        "(define greeting \"hello\")\n",
        encoding="utf-8",
    )
    # --- pgcli-history (pgcli-history): ~/.config/pgcli/history
    # Per the pgcli configuration documentation, the
    # default history_file location on Unix/Linux is
    # ~/.config/pgcli/history; an ALTER USER ... WITH
    # PASSWORD statement typed in a session leaves the
    # password there.
    (root / ".config" / "pgcli").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "pgcli" / "history").write_text(
        "ALTER USER app WITH PASSWORD '" + DUMMIES["pgcli_history_password"] + "';\n"
        "SELECT 1;\n",
        encoding="utf-8",
    )
    # --- mycli-history (mycli-history): ~/.mycli-history
    # Per the mycli configuration documentation, the
    # sample config shows history_file = ~/.mycli-history;
    # CREATE USER ... IDENTIFIED BY statements typed in
    # a session leave the password there.
    (root / ".mycli-history").write_text(
        "CREATE USER fixture IDENTIFIED BY '" + DUMMIES["mycli_history_password"] + "';\n"
        "SELECT 1;\n",
        encoding="utf-8",
    )
    # --- usql-history (usql-history): ~/.usql_history
    # Per the usql env package documentation, the
    # history file defaults to ~/.usql_history; a
    # connect command carrying a DSN password and an
    # ALTER USER ... WITH PASSWORD statement typed in
    # a session leave the passwords there.
    (root / ".usql_history").write_text(
        "\\c postgres://fixture:" + DUMMIES["usql_history_password"] + "@db.example.invalid:5432/fixturedb\n"
        "ALTER USER fixture WITH PASSWORD '" + DUMMIES["usql_history_password"] + "';\n"
        "SELECT 1;\n",
        encoding="utf-8",
    )
    # --- mssqlcli-history (mssqlcli-history): ~/.config/mssqlcli/history
    # Per the mssql-cli source, the default history_file
    # location is config_location() + "history" =
    # ~/.config/mssqlcli/history; an ALTER LOGIN ... WITH
    # PASSWORD = '...' statement typed in a session leaves
    # the password there.
    (root / ".config" / "mssqlcli").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "mssqlcli" / "history").write_text(
        "ALTER LOGIN app WITH PASSWORD = '" + DUMMIES["mssqlcli_history_password"] + "';\n"
        "SELECT 1;\n",
        encoding="utf-8",
    )
    # --- hive-history (hive-history): ~/.hivehistory
    # Per the Apache Hive CLI documentation, the Hive
    # CLI logs entered commands to $HOME/.hivehistory;
    # a set hive.jdbc.password=... statement typed in
    # a session leaves the password there.
    (root / ".hivehistory").write_text(
        "set hive.jdbc.password=" + DUMMIES["hive_history_password"] + ";\n"
        "SELECT 1;\n",
        encoding="utf-8",
    )
    # --- iotdb-history (iotdb-history): ~/.iotdb_history-<host>-<port>-<user>
    # Per the Apache IoTDB CLI source (JlineUtils), the
    # CLI saves its command history to
    # $HOME/.iotdb_history-<host hash>-<port>-<username
    # hash>; a CREATE PIPE ... WITH SINK (..., 'password'
    # = '...') statement typed in a session leaves the
    # sink password there.
    (root / ".iotdb_history-123456789-6667-987654321").write_text(
        "CREATE PIPE p1 WITH SINK ('node-urls' = '127.0.0.1:6667', 'password' = '" + DUMMIES["iotdb_history_password"] + "');\n"
        "SHOW TIMESERIES root.**;\n",
        encoding="utf-8",
    )
    # --- mclient-history (mclient-history): ~/.mapiclient_history_sql
    # Per the MonetDB mclient source (ReadlineTools.c),
    # with history saving enabled the client saves its
    # command history to $HOME/.mapiclient_history_<language>;
    # a CREATE USER ... WITH PASSWORD '...' statement
    # typed in a session leaves the password there.
    (root / ".mapiclient_history_sql").write_text(
        "CREATE USER app WITH PASSWORD '" + DUMMIES["mclient_history_password"] + "';\n"
        "SELECT 1;\n",
        encoding="utf-8",
    )
    # --- mysqlsh-history (mysqlsh-history): ~/.mysqlsh/history.sql
    # Per the MySQL Shell documentation, the Shell history
    # is kept under ~/.mysqlsh/ split by language, and
    # CREATE USER ... IDENTIFIED BY statements typed in a
    # SQL-mode session leave the password in history.sql.
    (root / ".mysqlsh").mkdir(parents=True, exist_ok=True)
    (root / ".mysqlsh" / "history.sql").write_text(
        "CREATE USER fixture IDENTIFIED BY '"
        + DUMMIES["mysqlsh_history_password"]
        + "';\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- influx-history (influx-history): ~/.influx_history
    # Per the InfluxDB 1 influx CLI documentation,
    # the CLI stores the last 1,000 commands in
    # ~/.influx_history, and CREATE USER ... WITH
    # PASSWORD statements typed in a session leave
    # the password there in plaintext.
    (root / ".influx_history").write_text(
        "CREATE USER fixture WITH PASSWORD '"
        + DUMMIES["influx_history_password"]
        + "' WITH ALL PRIVILEGES\n"
        "SELECT 42;\n",
        encoding="utf-8",
    )
    # --- spotifyd (spotifyd): ~/.config/spotifyd/spotifyd.conf
    # Per the spotifyd configuration documentation, the
    # daemon reads ~/.config/spotifyd/spotifyd.conf, whose
    # [global] section holds the account password in
    # cleartext on the `password` line.
    (root / ".config" / "spotifyd").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "spotifyd" / "spotifyd.conf").write_text(
        "[global]\n"
        'username = "fixtureuser"\n'
        'password = "' + DUMMIES["spotifyd_password"] + '"\n'
        'backend = "alsa"\n',
        encoding="utf-8",
    )
    # --- authinfo: ~/.authinfo
    (root / ".authinfo").write_text(
        "machine imap.example.com login fixtureuser password " + DUMMIES["authinfo_password"] + " port 993\n",
        encoding="utf-8",
    )

    # --- Mutt (mutt): ~/.muttrc
    # Per the Mutt manual, the muttrc holds the IMAP
    # account password in cleartext as `set imap_pass`.
    (root / ".muttrc").write_text(
        "set imap_user = 'fixtureuser@example.com'\n"
        "set imap_pass = '" + DUMMIES["mutt_password"] + "'\n"
        "set smtp_pass = $imap_pass\n",
        encoding="utf-8",
    )

    # --- NeoMutt (neomutt): XDG and legacy neomuttrc paths
    neomutt_dir = root / ".config" / "neomutt"
    neomutt_dir.mkdir(parents=True)
    (neomutt_dir / "neomuttrc").write_text(
        'set imap_pass = "' + DUMMIES["neomutt_pass"] + '"\n'
        'set smtp_pass = "' + DUMMIES["neomutt_pass"] + '"\n'
        'set imap_pass = "$imap_pass"\n'
        'set pop_pass = "`pass show mail`"\n',
        encoding="utf-8",
    )
    (root / ".neomuttrc").write_text(
        "set pop_pass = '" + DUMMIES["neomutt_pass"] + "'\n",
        encoding="utf-8",
    )

    # --- OfflineIMAP (offlineimap): ~/.offlineimaprc
    # Per the OfflineIMAP documentation, the
    # .offlineimaprc holds the IMAP account password in
    # cleartext as `remotepass` in a Repository section.
    # The remotepasseval line must not fire.
    (root / ".offlineimaprc").write_text(
        "[Repository Remote]\n"
        "type = IMAP\n"
        "remoteuser = fixtureuser@example.com\n"
        "remotepass = " + DUMMIES["offlineimap_password"] + "\n"
        "remotepasseval = get_pass()\n",
        encoding="utf-8",
    )

    # --- isync/mbsync (mbsync): ~/.mbsyncrc
    # Per the isync documentation, the .mbsyncrc holds
    # the IMAP account password in cleartext as `Pass`
    # in an IMAPAccount section. The PassCmd line must
    # not fire.
    (root / ".mbsyncrc").write_text(
        "IMAPAccount fixture\n"
        "Host imap.example.com\n"
        "User fixtureuser@example.com\n"
        "Pass " + DUMMIES["mbsync_password"] + "\n"
        "PassCmd \"pass mail/fixture\"\n",
        encoding="utf-8",
    )

    # --- mpop (mpop): ~/.mpoprc
    # Per the mpop manual, the .mpoprc holds the POP3
    # account password in cleartext as the argument of
    # the `password` command. The passwordeval line must
    # not fire.
    (root / ".mpoprc").write_text(
        "account fixture\n"
        "host pop.example.com\n"
        "user fixtureuser@example.com\n"
        "password " + DUMMIES["mpop_password"] + "\n"
        "passwordeval \"pass mail/fixture\"\n",
        encoding="utf-8",
    )

    # --- getmail (getmail): ~/.getmail/getmailrc
    # Per the getmail configuration documentation, the
    # getmailrc [retriever] section holds the mail
    # account password in cleartext as `password = ...`.
    getmail_dir = root / ".getmail"
    getmail_dir.mkdir(parents=True, exist_ok=True)
    (getmail_dir / "getmailrc").write_text(
        "[retriever]\n"
        "type = SimpleIMAPSSLRetriever\n"
        "server = imap.example.com\n"
        "username = fixtureuser@example.com\n"
        "password = " + DUMMIES["getmail_password"] + "\n"
        "[destination]\n"
        "type = Maildir\n"
        "path = ~/Maildir/\n",
        encoding="utf-8",
    )

    # --- pidgin (pidgin): ~/.purple/accounts.xml
    # Per the Pidgin developers' PlainTextPasswords page,
    # libpurple stores remembered account passwords
    # unencrypted in accounts.xml as the body of a
    # <password> element.
    pidgin_dir = root / ".purple"
    pidgin_dir.mkdir(parents=True, exist_ok=True)
    (pidgin_dir / "accounts.xml").write_text(
        "<?xml version='1.0' encoding='UTF-8' ?>\n"
        "<accounts version='1.0'>\n"
        "  <account>\n"
        "    <protocol>prpl-jabber</protocol>\n"
        "    <name>fixtureuser@example.com</name>\n"
        "    <password>" + DUMMIES["pidgin_password"] + "</password>\n"
        "    <alias>fixture</alias>\n"
        "  </account>\n"
        "</accounts>\n",
        encoding="utf-8",
    )

    # --- weechat (weechat): ~/.config/weechat/irc.conf
    # Per the WeeChat documentation, the IRC plugin config
    # holds server passwords in plaintext as
    # <server>.password values.
    weechat_dir = root / ".config" / "weechat"
    weechat_dir.mkdir(parents=True, exist_ok=True)
    (weechat_dir / "irc.conf").write_text(
        "[server]\n"
        "libera.addresses = \"irc.libera.chat/6697\"\n"
        "libera.password = \"" + DUMMIES["weechat_password"] + "\"\n"
        "libera.sasl_username = \"fixtureuser\"\n",
        encoding="utf-8",
    )

    # --- irssi (irssi): ~/.irssi/config
    # Per the Irssi documentation / configuration
    # examples, the servers list in ~/.irssi/config
    # holds server passwords in plaintext as
    # password = "..."; entries.
    irssi_dir = root / ".irssi"
    irssi_dir.mkdir(parents=True, exist_ok=True)
    (irssi_dir / "config").write_text(
        "servers = (\n"
        "  {\n"
        "    address = \"irc.libera.chat\";\n"
        "    chatnet = \"libera\";\n"
        "    password = \"" + DUMMIES["irssi_password"] + "\";\n"
        "  }\n"
        ");\n",
        encoding="utf-8",
    )

    # --- hexchat (hexchat): ~/.config/hexchat/servlist.conf
    # Per the HexChat documentation and the servlist.c
    # save format, servlist.conf holds each network's
    # password in plaintext as a P= line.
    hexchat_dir = root / ".config" / "hexchat"
    hexchat_dir.mkdir(parents=True, exist_ok=True)
    (hexchat_dir / "servlist.conf").write_text(
        "v=2.16.2\n"
        "\n"
        "N=Libera Chat\n"
        "I=fixtureuser\n"
        "U=fixtureuser\n"
        "R=Fixture User\n"
        "P=" + DUMMIES["hexchat_password"] + "\n"
        "L=4\n"
        "F=13\n"
        "D=0\n"
        "S=irc.libera.chat/+6697\n",
        encoding="utf-8",
    )

    # --- filezilla (filezilla): ~/.config/filezilla/sitemanager.xml
    # Per the FileZilla saved-site format, sitemanager.xml
    # holds each saved site's password as the body of a
    # <Pass> element, base64-encoded by default.
    filezilla_dir = root / ".config" / "filezilla"
    filezilla_dir.mkdir(parents=True, exist_ok=True)
    (filezilla_dir / "sitemanager.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<FileZilla3>\n"
        "  <Servers>\n"
        "    <Server>\n"
        "      <Host>ftp.example.com</Host>\n"
        "      <Port>21</Port>\n"
        "      <Protocol>0</Protocol>\n"
        "      <User>fixtureuser</User>\n"
        '      <Pass encoding="base64">'
        + DUMMIES["filezilla_password"]
        + "</Pass>\n"
        "      <Logontype>1</Logontype>\n"
        "      <Name>Fixture Site</Name>\n"
        "    </Server>\n"
        "  </Servers>\n"
        "</FileZilla3>\n",
        encoding="utf-8",
    )

    # --- lftp (lftp): ~/.local/share/lftp/bookmarks
    # Per the lftp man page, with bmk:save-passwords the
    # bookmarks file holds each bookmark as
    # `<name> <scheme>://<user>:<password>@<host>/...`
    # with the password in plain text.
    lftp_dir = root / ".local" / "share" / "lftp"
    lftp_dir.mkdir(parents=True, exist_ok=True)
    (lftp_dir / "bookmarks").write_text(
        "fixturesite ftp://fixtureuser:"
        + DUMMIES["lftp_password"]
        + "@ftp.example.com/pub\n",
        encoding="utf-8",
    )

    # --- quassel (quassel): ~/.config/quassel-irc.org/quasselclient.conf
    # Per Quassel bugs #1448 / #1505, the client
    # configuration file holds the core account
    # password in plain text as a numbered
    # `N\\Password=...` line under [CoreAccounts].
    quassel_dir = root / ".config" / "quassel-irc.org"
    quassel_dir.mkdir(parents=True, exist_ok=True)
    (quassel_dir / "quasselclient.conf").write_text(
        "[CoreAccounts]\n"
        "1\\AccountId=1\n"
        "1\\HostName=core.example.com\n"
        "1\\Password=" + DUMMIES["quassel_password"] + "\n"
        "1\\User=fixture\n",
        encoding="utf-8",
    )

    # --- ncftp (ncftp): ~/.ncftp/bookmarks
    # Per NcFTP's bookmark.c, each bookmark is one
    # comma-separated line: name, host, user, password
    # (base64), account, directory, ...
    ncftp_dir = root / ".ncftp"
    ncftp_dir.mkdir(parents=True, exist_ok=True)
    (ncftp_dir / "bookmarks").write_text(
        "testbm,ftp.example.invalid,testuser,"
        + DUMMIES["ncftp_password"]
        + ",,/pub,I,21,0,0,0,0,1\n",
        encoding="utf-8",
    )

    # --- ncftp-history (ncftp-history):
    # ~/.ncftp/history. Per the NcFTP source
    # (ncftp/readln.c and readln.h),
    # kHistoryFileName is "history" inside
    # $HOME/.ncftp and SaveHistory persists
    # the commands typed verbatim, so an
    # `open ftp://user:pass@host` line typed
    # in a session leaves the FTP password
    # there. The ("history", "lftp_password")
    # EXPECTED pair is added with this
    # target; ("history",
    # "generic_assignment") already exists
    # via other history targets.
    (ncftp_dir / "history").write_text(
        "open ftp://ftpuser:"
        + DUMMIES["ncftp_history_url_password"]
        + "@ftp.example.invalid/pub\n"
        'api_key = "'
        + DUMMIES["ncftp_history_api_key"]
        + '"\n'
        "ls -l\n",
        encoding="utf-8")

    # --- Yafc (yafc): ~/.yafc/bookmarks + ~/.yafc/history
    # Per Yafc's source (sebastinas/yafc), the
    # bookmarks file holds netrc-like autologin
    # entries with plaintext passwords, and the
    # history file saves input lines verbatim.
    # The ("bookmarks", "fetchmail_password") /
    # ("bookmarks", "mpop_password") /
    # ("bookmarks", "msmtp_password") /
    # ("bookmarks", "sitecopy_password") EXPECTED
    # pairs are added with this target: all four
    # keyword-anchored patterns fire on the
    # bookmarks `password` line. The
    # ("bookmarks", "lftp_password") and
    # ("history", ...) pairs already exist.
    yafc_dir = root / ".yafc"
    yafc_dir.mkdir(parents=True, exist_ok=True)
    (yafc_dir / "bookmarks").write_text(
        "machine ftp.example.com\n"
        "  login alice\n"
        "  password " + DUMMIES["yafc_bookmark_password"] + "\n"
        "machine ftp://bob:" + DUMMIES["yafc_url_password"] + "@ftp2.example.com\n"
        "  login bob\n",
        encoding="utf-8")
    (yafc_dir / "history").write_text(
        "open ftp://carol:" + DUMMIES["yafc_history_password"] + "@ftp3.example.com\n"
        "api_key = " + DUMMIES["yafc_history_api_key"] + "\n"
        "cd /pub\n"
        "get file.tar.gz\n",
        encoding="utf-8")

    # --- weex (weex): ~/.weexrc + ~/.weex/weexrc
    # Per the weex(1) man page, the config file is
    # ~/.weexrc or ~/.weex/weexrc and its Password
    # parameter is a plaintext password.
    (root / ".weexrc").write_text(
        "[site1]\n"
        "HostName = ftp.example.com\n"
        "LoginName = alice\n"
        "Password = " + DUMMIES["weex_password"] + "\n"
        "SrcDir = /home/alice/site\n"
        "DestDir = /\n",
        encoding="utf-8")
    weex_dir = root / ".weex"
    weex_dir.mkdir(parents=True, exist_ok=True)
    (weex_dir / "weexrc").write_text(
        "[site2]\n"
        "HostName = ftp2.example.com\n"
        "LoginName = bob\n"
        "Password = " + DUMMIES["weex_dir_password"] + "\n",
        encoding="utf-8")

    # --- w3m (w3m): ~/.w3m/passwd
    # Per w3m doc/README.passwd, the passwd file holds
    # HTTP/proxy authentication passwords as
    # `passwd <value>` keyword lines.
    w3m_dir = root / ".w3m"
    w3m_dir.mkdir(parents=True, exist_ok=True)
    (w3m_dir / "passwd").write_text(
        "machine example.com\n"
        "port 443\n"
        "path /private\n"
        "realm Members\n"
        "login alice\n"
        "passwd " + DUMMIES["w3m_password"] + "\n",
        encoding="utf-8")

    # --- visidata-history (visidata-history):
    # ~/.local/share/visidata/input_history.jsonl
    # Per VisiData's official documentation, the
    # data directory holds the input history in
    # input_history.jsonl, so a connection string
    # or an API key assignment entered as VisiData
    # input leaves the credential there. The
    # ("input_history.jsonl", ...) EXPECTED pairs
    # are added with this target because the file
    # name is unique to VisiData.
    visidata_dir = root / ".local" / "share" / "visidata"
    visidata_dir.mkdir(parents=True, exist_ok=True)
    (visidata_dir / "input_history.jsonl").write_text(
        '"postgres://appuser:'
        + DUMMIES["visidata_history_uri_password"]
        + '@db.example.invalid:5432/app"\n'
        'api_key = "'
        + DUMMIES["visidata_history_api_key"]
        + '"\n'
        "sum(col('amount'))\n",
        encoding="utf-8")

    # --- WinSCP (winscp): ~/AppData/Roaming/WinSCP.ini
    # Per WinSCP's official documentation, the INI config
    # at %APPDATA%\\WinSCP.ini holds stored sessions whose
    # Password= lines carry the obfuscated session
    # password. The ("WinSCP.ini", "generic_assignment")
    # EXPECTED pair is added with this target because the
    # file name is unique to it.
    winscp_dir = root / "AppData" / "Roaming"
    winscp_dir.mkdir(parents=True, exist_ok=True)
    (winscp_dir / "WinSCP.ini").write_text(
        "[Sessions\\fixture]\n"
        "HostName=example.com\n"
        "UserName=fixtureuser\n"
        "Password=" + DUMMIES["winscp_session_password"] + "\n",
        encoding="utf-8")

    # --- mRemoteNG (mremoteng): ~/AppData/Roaming/mRemoteNG/confCons.xml
    # Per mRemoteNG's official site, installed copies store
    # saved connections in confCons.xml under
    # %APPDATA%\\mRemoteNG, and each connection carries a
    # Password attribute holding the (default-key recoverable)
    # connection password. The ("confCons.xml",
    # "generic_assignment") EXPECTED pair is added with this
    # target because the file name is unique to it.
    mremoteng_dir = root / "AppData" / "Roaming" / "mRemoteNG"
    mremoteng_dir.mkdir(parents=True, exist_ok=True)
    (mremoteng_dir / "confCons.xml").write_text(
        '<Connections Name="Connections">\n'
        '<Node Name="fixture" Type="Connection" '
        'Hostname="example.com" Username="fixtureuser" '
        'Password="' + DUMMIES["mremoteng_connection_password"] + '" />\n'
        "</Connections>\n",
        encoding="utf-8")

    # --- Kopia (kopia): ~/.config/kopia/repository.config
    # Per Kopia's official CLI reference, the per-connection
    # configuration file is repository.config under
    # ~/.config/kopia on Linux (and the macOS / Windows
    # equivalents), and its documented example configuration
    # stores the storage connection parameters, including an
    # S3 accessKeyID and secretAccessKey, in plaintext JSON.
    # The ("repository.config", "aws_access_key_id") and
    # ("repository.config", "kopia_secret_access_key")
    # EXPECTED pairs are added with this target because the
    # file name is unique to it.
    kopia_dir = root / ".config" / "kopia"
    kopia_dir.mkdir(parents=True, exist_ok=True)
    (kopia_dir / "repository.config").write_text(
        '{\n'
        '  "storage": {\n'
        '    "type": "s3",\n'
        '    "config": {\n'
        '      "bucket": "fixture-bucket",\n'
        '      "endpoint": "s3.example.com",\n'
        '      "accessKeyID": "' + DUMMIES["kopia_s3_access_key_id"] + '",\n'
        '      "secretAccessKey": "' + DUMMIES["kopia_s3_secret_access_key"] + '"\n'
        "    }\n"
        "  },\n"
        '  "caching": {\n'
        '    "cacheDirectory": "/home/fixture/.cache/kopia/0123456789abcdef-1",\n'
        '    "maxCacheSize": 524288000,\n'
        '    "maxListCacheDuration": 600\n'
        "  }\n"
        "}\n",
        encoding="utf-8")

    # --- resticprofile (resticprofile): ~/.config/resticprofile/profiles.yaml
    # Per resticprofile's official documentation, the
    # per-user configuration folder on Linux is
    # ~/.config/resticprofile and the default file name
    # is profiles (here profiles.yaml); all restic flags
    # can be defined in a profile, so a `password` entry
    # holds the repository password in plaintext, a
    # profile env section can hold AWS keys, and the
    # documented Azure example stores AZURE_ACCOUNT_KEY
    # in the env section. The ("profiles.yaml",
    # "generic_assignment"), ("profiles.yaml",
    # "aws_access_key_id") and ("profiles.yaml",
    # "resticprofile_azure_account_key") EXPECTED pairs
    # are added with this target because the file name
    # is unique to it among the fixture files.
    resticprofile_dir = root / ".config" / "resticprofile"
    resticprofile_dir.mkdir(parents=True, exist_ok=True)
    (resticprofile_dir / "profiles.yaml").write_text(
        'version: "1"\n'
        "\n"
        "default:\n"
        '  repository: "s3:s3.example.com/fixture-bucket"\n'
        '  password: "' + DUMMIES["resticprofile_repository_password"] + '"\n'
        "  env:\n"
        "    AWS_ACCESS_KEY_ID: " + DUMMIES["resticprofile_aws_access_key_id"] + "\n"
        "    AWS_SECRET_ACCESS_KEY: " + DUMMIES["resticprofile_aws_secret_access_key"] + "\n"
        "  backup:\n"
        "    source:\n"
        '      - "/home/fixture"\n'
        "\n"
        "azure:\n"
        '  repository: "azure:restic:/"\n'
        '  password-file: "key"\n'
        "  env:\n"
        "    AZURE_ACCOUNT_NAME: my_storage_account\n"
        "    AZURE_ACCOUNT_KEY: " + DUMMIES["resticprofile_azure_account_key"] + "\n"
        "  backup:\n"
        "    source:\n"
        '      - "/home/fixture"\n',
        encoding="utf-8")

    # --- duplicacy (duplicacy): ~/.duplicacy/preferences
    # Per Duplicacy's official GitHub wiki ("Managing
    # Passwords" page), passwords/keys saved via the
    # `set` command are stored in the preferences file
    # `.duplicacy/preferences` (JSON) in plaintext when
    # not using a secret vault/keyring; when the home
    # directory itself is a repository, that is
    # ~/.duplicacy/preferences. The ("preferences",
    # "generic_assignment"), ("preferences",
    # "aws_access_key_id"), ("preferences",
    # "gallerydl_password") and ("preferences",
    # "duplicacy_cloud_key") EXPECTED pairs are added
    # with this target because the file name
    # "preferences" is unique to it among the fixture
    # files.
    duplicacy_dir = root / ".duplicacy"
    duplicacy_dir.mkdir(parents=True, exist_ok=True)
    (duplicacy_dir / "preferences").write_text(
        '[\n'
        '  {\n'
        '    "name": "default",\n'
        '    "id": "fixture-repo",\n'
        '    "repository": "/home/fixture/Documents",\n'
        '    "storage": "s3:s3.example.com/fixture-bucket",\n'
        '    "encrypted": true,\n'
        '    "keys": {\n'
        '      "password": "' + DUMMIES["duplicacy_storage_password"] + '",\n'
        '      "s3_id": "' + DUMMIES["duplicacy_s3_id"] + '",\n'
        '      "s3_secret": "' + DUMMIES["duplicacy_s3_secret"] + '",\n'
        '      "b2_key": "' + DUMMIES["duplicacy_b2_key"] + '",\n'
        '      "azure_key": "' + DUMMIES["duplicacy_azure_key"] + '"\n'
        "    }\n"
        "  }\n"
        "]\n",
        encoding="utf-8")

    # --- spotDL (spotdl): ~/.config/spotdl/config.json
    # Per spotDL's official documentation, the config
    # file holds the Spotify client_id / client_secret
    # in plaintext JSON. The ("config.json",
    # "generic_assignment") EXPECTED pair already
    # exists from other targets, so no new pair is
    # added with this target (regctl precedent).
    (root / ".config" / "spotdl").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "spotdl" / "config.json").write_text(
        "{\n"
        '  "client_id": "dummyclientid123456",\n'
        '  "client_secret": "' + DUMMIES["spotdl_client_secret"] + '"\n'
        "}\n",
        encoding="utf-8")

    # --- megatools (megatools): ~/.megarc
    # Per the megatools manual page megarc(5), the INI
    # config file ~/.megarc holds the login credentials
    # in plaintext in its [Login] section. The
    # (".megarc", "generic_assignment") EXPECTED pair
    # is added with this target; the file name is
    # unique among the fixture files.
    (root / ".megarc").write_text(
        "[Login]\n"
        "Username = user@example.com\n"
        "Password = " + DUMMIES["megatools_password"] + "\n",
        encoding="utf-8")

    # --- OpenVPN (openvpn): ~/.config/openvpn/client.ovpn
    # A leftover .ovpn profile commonly embeds the
    # client private key inline in a <key> block, so
    # the existing private_key_block pattern catches
    # it. The ("client.ovpn", "private_key_block")
    # EXPECTED pair is added with this target.
    openvpn_dir = root / ".config" / "openvpn"
    openvpn_dir.mkdir(parents=True, exist_ok=True)
    (openvpn_dir / "client.ovpn").write_text(
        "client\n"
        "dev tun\n"
        "proto udp\n"
        "remote vpn.example.com 1194\n"
        "<key>\n"
        + DUMMIES["private_key_block"] + "\n"
        "-----END PRIVATE KEY-----\n"
        "</key>\n",
        encoding="utf-8")

    # --- lakeFS (lakefs): ~/.lakectl.yaml
    # Per the official lakeFS documentation,
    # `lakectl config` writes the credentials
    # (credentials.access_key_id /
    # credentials.secret_access_key) and the server
    # endpoint to ~/.lakectl.yaml in plaintext YAML.
    # The access key ID fires the existing
    # aws_access_key_id pattern and the secret
    # fires the existing generic_assignment
    # pattern; the (".lakectl.yaml", ...) EXPECTED
    # pairs are new with this target because no
    # other target yields that file name.
    (root / ".lakectl.yaml").write_text(
        'credentials:\n'
        '  access_key_id: ' + DUMMIES["lakefs_access_key_id"] + '\n'
        '  secret_access_key: ' + DUMMIES["lakefs_secret_access_key"] + '\n'
        'server:\n'
        '  endpoint_url: "http://localhost:8000"\n',
        encoding="utf-8")

    # --- Clever Cloud (clevercloud): ~/.config/clever-cloud/clever-tools.json
    # Per the official Clever Cloud documentation,
    # `clever login` stores the OAuth token and
    # secret in clever-tools.json in the OS config
    # directory, and all profiles are stored in
    # that file with each profile containing the
    # authentication data. Both values fire the
    # existing generic_assignment pattern; the
    # ("clever-tools.json", "generic_assignment")
    # EXPECTED pair is new with this target because
    # no other target yields that file name.
    clevercloud_dir = root / ".config" / "clever-cloud"
    clevercloud_dir.mkdir(parents=True, exist_ok=True)
    (clevercloud_dir / "clever-tools.json").write_text(
        '{\n'
        '  "profiles": [\n'
        '    {"alias": "default",\n'
        '     "token": "' + DUMMIES["clevercloud_token"] + '",\n'
        '     "secret": "' + DUMMIES["clevercloud_secret"] + '"}\n'
        '  ]\n'
        '}\n',
        encoding="utf-8")

    # --- Serverless Framework (serverless): ~/.serverlessrc
    # Per the official Serverless Framework
    # documentation, `serverless login` saves the
    # session or a License Key in ~/.serverlessrc,
    # a License Key saved at login is stored under
    # the key's org, and with a user session an
    # Access Key created for an org is saved in the
    # same file. Both saved keys fire the dedicated
    # serverless_rc_key pattern; the
    # (".serverlessrc", "serverless_rc_key")
    # EXPECTED pair is new with this target because
    # no other target yields that file name.
    (root / ".serverlessrc").write_text(
        '{\n'
        '  "accessKeys": {"myorg": "' + DUMMIES["serverless_access_key"] + '"},\n'
        '  "licenseKeys": {"myorg": "' + DUMMIES["serverless_license_key"] + '"}\n'
        '}\n',
        encoding="utf-8")

    # --- Ionic CLI (ionic): ~/.ionic/config.json
    # Per the official Ionic CLI documentation,
    # `ionic login` retrieves a user token which is
    # stored in the CLI config, and the global
    # configuration file is usually located at
    # ~/.ionic/config.json, with the token under
    # the `user` key of the `tokens` object. Only
    # the user token fires the dedicated
    # ionic_user_token pattern; the
    # ("config.json", "ionic_user_token") EXPECTED
    # pair is new with this target because no other
    # target fires that pattern on that file name.
    ionic_dir = root / ".ionic"
    ionic_dir.mkdir(parents=True, exist_ok=True)
    (ionic_dir / "config.json").write_text(
        '{\n'
        '  "tokens": {\n'
        '    "telemetry": "' + DUMMIES["ionic_telemetry_token"] + '",\n'
        '    "user": "' + DUMMIES["ionic_user_token"] + '"\n'
        '  },\n'
        '  "user": {"id": "12345", "email": "dev@example.com"}\n'
        '}\n',
        encoding="utf-8")

    # --- Astra CLI (astra): ~/.astrarc
    # Per the official DataStax documentation,
    # Astra CLI configuration profiles are stored
    # in .astrarc as INI sections holding
    # ASTRA_DB_APPLICATION_TOKEN=AstraCS:... in
    # plaintext. The dummy token fires the
    # dedicated astra_application_token pattern
    # (generic_assignment cannot fire: its value
    # charset excludes ":"); the
    # (".astrarc", "astra_application_token")
    # EXPECTED pair is new with this target
    # because no other target yields that file
    # name.
    (root / ".astrarc").write_text(
        "[default]\n"
        "ASTRA_DB_APPLICATION_TOKEN=" + DUMMIES["astra_token"] + "\n",
        encoding="utf-8")

    # --- Storj Uplink CLI (storj): ~/.config/storj/uplink/access.json
    # Per the official storj/storj source, uplink
    # stores serialized access grants in access.json
    # in the CLI config directory as {"Default":
    # <name>, "Accesses": {<name>: <grant>}}. The
    # dummy grant fires the dedicated
    # storj_access_grant pattern (no existing pattern
    # fires on it: the grant is an opaque serialized
    # string under a non-secret-bearing access name);
    # the ("access.json", "storj_access_grant")
    # EXPECTED pair is new with this target because
    # no other target yields that file name.
    storj_dir = root / ".config" / "storj" / "uplink"
    storj_dir.mkdir(parents=True, exist_ok=True)
    (storj_dir / "access.json").write_text(
        '{\n'
        '\t"Default": "default",\n'
        '\t"Accesses": {\n'
        '\t\t"default": "' + DUMMIES["storj_access_grant"] + '"\n'
        '\t}\n'
        '}\n',
        encoding="utf-8")

    # --- Replicate CLI (replicate): ~/.config/replicate/hosts
    # Per the official replicate/cli source
    # (internal/config/auth.go), `replicate auth
    # login` stores the API token in the YAML
    # hosts file at ~/.config/replicate/hosts as
    # a host -> {token: ...} map written with
    # mode 0644. The dummy token fires the
    # existing replicate_api_token pattern; the
    # ("hosts", "replicate_api_token") EXPECTED
    # pair is new with this target because no
    # other target yields that file name.
    replicate_dir = root / ".config" / "replicate"
    replicate_dir.mkdir(parents=True, exist_ok=True)
    (replicate_dir / "hosts").write_text(
        "api.replicate.com:\n"
        "    token: " + DUMMIES["replicate_api_token"] + "\n",
        encoding="utf-8")

    # --- Teleport tsh (teleport): ~/.tsh/keys/<proxy>/<user>[.key]
    # Per the official gravitational/teleport source
    # (api/utils/keypaths/keypaths.go), `tsh login`
    # stores the SSH private key at
    # ~/.tsh/keys/<proxy>/<username> (no extension)
    # and the TLS private key at
    # ~/.tsh/keys/<proxy>/<username>.key, both as PEM
    # private-key blocks. The dummy key bodies fire
    # the existing private_key_block pattern; the
    # ("alice", "private_key_block") and
    # ("alice.key", "private_key_block") EXPECTED
    # pairs are new with this target because no
    # other target yields those file names.
    teleport_dir = root / ".tsh" / "keys" / "teleport.example.com"
    teleport_dir.mkdir(parents=True, exist_ok=True)
    (teleport_dir / "alice").write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + DUMMIES["teleport_key_body"] + "\n"
        "-----END OPENSSH PRIVATE KEY-----\n",
        encoding="utf-8")
    (teleport_dir / "alice.key").write_text(
        "-----BEGIN PRIVATE KEY-----\n"
        + DUMMIES["teleport_key_body"] + "\n"
        "-----END PRIVATE KEY-----\n",
        encoding="utf-8")

    # --- Pantheon Terminus CLI (terminus):
    # ~/.terminus/cache/tokens/<email>
    # Per the official pantheon-systems/terminus
    # source (SavedTokens / SavedToken /
    # FileStore), a saved machine token is a JSON
    # file named by account email in the tokens
    # cache dir, whose "token" field holds the
    # machine token in plaintext. The dummy token
    # fires the existing generic_assignment
    # pattern; the ("fixture@example.com",
    # "generic_assignment") EXPECTED pair is new
    # with this target because the basename is the
    # fixture account email.
    terminus_dir = root / ".terminus" / "cache" / "tokens"
    terminus_dir.mkdir(parents=True, exist_ok=True)
    (terminus_dir / "fixture@example.com").write_text(
        "{\n"
        '    "token": "' + DUMMIES["terminus_token"] + '",\n'
        '    "email": "fixture@example.com"\n'
        "}\n",
        encoding="utf-8")

    # --- Truss / Baseten CLI (truss):
    # ~/.trussrc
    # Per the official basetenlabs/truss source
    # (truss/remote/remote_factory.py), remote
    # configs are read from ~/.trussrc via
    # ConfigParser and the api_key secret is
    # stored inline in plaintext when the system
    # keyring is unavailable. The dummy key fires
    # the existing generic_assignment pattern;
    # the (".trussrc", "generic_assignment")
    # EXPECTED pair is new with this target
    # because no other target yields that file
    # name.
    (root / ".trussrc").write_text(
        "[baseten]\n"
        "remote_url = https://app.baseten.co\n"
        "api_key = " + DUMMIES["truss_api_key"] + "\n",
        encoding="utf-8")

    # --- mmctl / Mattermost CLI (mmctl):
    # ~/.config/mmctl/config
    # Per the official mattermost/mattermost
    # source (server/cmd/mmctl/commands/
    # auth_utils.go), credentials are written in
    # plaintext JSON to ~/.config/mmctl/config
    # with the token under the "authToken" field.
    # The dummy token fires the existing
    # generic_assignment pattern (whose
    # ("config", "generic_assignment") EXPECTED
    # pair already exists from other targets) and
    # the sanity_auth_token pattern anchored on
    # the same authToken key; the
    # ("config", "sanity_auth_token") EXPECTED
    # pair is new with this target because no
    # other target yields a file named "config"
    # holding an authToken field.
    mmctl_dir = root / ".config" / "mmctl"
    mmctl_dir.mkdir(parents=True, exist_ok=True)
    (mmctl_dir / "config").write_text(
        "{\n"
        '    "local": {\n'
        '        "name": "local",\n'
        '        "username": "sysadmin",\n'
        '        "authToken": "' + DUMMIES["mmctl_auth_token"] + '",\n'
        '        "authMethod": "T",\n'
        '        "instanceUrl": "https://chat.example.com",\n'
        '        "active": true\n'
        "    }\n"
        "}\n",
        encoding="utf-8")

    # --- madonctl / Mastodon CLI (madonctl):
    # ~/.config/madonctl/madonctl.yaml
    # Per the official McKael/madonctl source
    # (cmd/root.go) and configuration.md, the
    # default configuration file is
    # ~/.config/madonctl/madonctl.yaml and holds
    # the instance, login and credentials, with
    # the user access token under the
    # "access_token" field in plaintext YAML.
    # The dummy token fires the existing
    # generic_assignment pattern; the
    # ("madonctl.yaml", "generic_assignment")
    # EXPECTED pair is new with this target
    # because no other target yields a file named
    # "madonctl.yaml".
    madonctl_dir = root / ".config" / "madonctl"
    madonctl_dir.mkdir(parents=True, exist_ok=True)
    (madonctl_dir / "madonctl.yaml").write_text(
        "default:\n"
        "  instance: https://mastodon.social\n"
        "  login: user@example.com\n"
        '  access_token: "' + DUMMIES["madonctl_access_token"] + '"\n',
        encoding="utf-8")

    # --- bugwarrior (bugwarrior):
    # ~/.config/bugwarrior/bugwarriorrc
    # Per the official GothenburgBitFactory/
    # bugwarrior documentation (manpage.rst,
    # "Configuration files"), the configuration
    # is read from ~/.config/bugwarrior/
    # bugwarriorrc (among the default locations),
    # and common_configuration.rst shows the
    # service credential held in plaintext in
    # that file ("github.token = ..."), with the
    # @oracle: forms as the non-plaintext
    # alternative. The dummy token fires the
    # existing generic_assignment pattern; the
    # ("bugwarriorrc", "generic_assignment")
    # EXPECTED pair is new with this target
    # because no other target yields a file named
    # "bugwarriorrc".
    bugwarrior_dir = root / ".config" / "bugwarrior"
    bugwarrior_dir.mkdir(parents=True, exist_ok=True)
    (bugwarrior_dir / "bugwarriorrc").write_text(
        "[general]\n"
        "  targets = my_github\n"
        "\n"
        "[my_github]\n"
        "  service = github\n"
        "  github.login = user\n"
        "  github.token = " + DUMMIES["bugwarrior_github_token"] + "\n"
        "  github.username = user\n",
        encoding="utf-8")

    # --- Vast.ai CLI (vastai):
    # ~/.config/vastai/vast_api_key and ~/.vast_api_key
    # Per the official Vast.ai CLI authentication
    # documentation, `vastai set api-key` writes the
    # key to ~/.config/vastai/vast_api_key, and older
    # versions used the legacy ~/.vast_api_key; the
    # file contains nothing but the raw key, "a long
    # hexadecimal number" per the official README.
    # The dummy 64-char hex key (the DUMMIES entry
    # above) fires the dedicated vastai_api_key
    # pattern (count=1 per file); the
    # ("vast_api_key", "vastai_api_key") and
    # (".vast_api_key", "vastai_api_key") EXPECTED
    # pairs are added with this target.
    (root / ".config" / "vastai").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "vastai" / "vast_api_key").write_text(
        DUMMIES["vastai_api_key"] + "\n",
        encoding="utf-8")
    (root / ".vast_api_key").write_text(
        DUMMIES["vastai_api_key"] + "\n",
        encoding="utf-8")

    # --- Chainguard chainctl (chainctl):
    # ~/.cache/chainguard/<audience>/oidc-token,
    # ~/.cache/chainguard/<audience>/refresh-token and
    # ~/.cache/chainguard/.refresh-families/<family>
    # Per the official Chainguard documentation
    # ("How to install chainctl", "Authentication
    # tokens"), chainctl stores access tokens at
    # chainguard/<AUDIENCE>/oidc-token and refresh
    # tokens in chainguard/.refresh-families/ (earlier
    # releases: a refresh-token file per audience
    # directory) in the OS cache directory. Each file
    # holds the raw token, so the planted dummy JWT
    # (DUMMIES["jwt_token"]) fires the existing jwt
    # pattern (probe-confirmed count=1 per file); the
    # ("oidc-token", "jwt"), ("refresh-token", "jwt")
    # and ("refresh-family-fixture", "jwt") EXPECTED
    # pairs are added with this target.
    audience_dir = root / ".cache" / "chainguard" / "https---console-api.enforce.dev"
    audience_dir.mkdir(parents=True, exist_ok=True)
    (audience_dir / "oidc-token").write_text(
        DUMMIES["jwt_token"] + "\n",
        encoding="utf-8")
    (audience_dir / "refresh-token").write_text(
        DUMMIES["jwt_token"] + "\n",
        encoding="utf-8")
    families_dir = root / ".cache" / "chainguard" / ".refresh-families"
    families_dir.mkdir(parents=True, exist_ok=True)
    (families_dir / "refresh-family-fixture").write_text(
        DUMMIES["jwt_token"] + "\n",
        encoding="utf-8")

    # --- Apptainer (apptainer):
    # ~/.apptainer/remote.yaml
    # Per the official Apptainer User Guide
    # ("Remote Endpoints"), remote endpoints are
    # stored in ~/.apptainer/remote.yaml and
    # `apptainer remote login` stores the supplied
    # token there unencrypted ("Token stored in
    # /home/<user>/.apptainer/remote.yaml"). The
    # planted dummy token on the per-remote `token:`
    # line fires generic_assignment (probe-confirmed
    # count=1); the ("remote.yaml",
    # "generic_assignment") EXPECTED pair is added
    # with this target.
    (root / ".apptainer").mkdir(parents=True, exist_ok=True)
    (root / ".apptainer" / "remote.yaml").write_text(
        "Active: myremote\n"
        "Remotes:\n"
        "    myremote:\n"
        "        url: enterprise.example.com\n"
        "        token: " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8")

    # --- Perforce Helix Core (perforce):
    # ~/.p4tickets and ~/p4tickets.txt
    # Per the official Helix Core documentation,
    # `p4 login` tickets are stored in
    # $HOME/.p4tickets on UNIX and in
    # %USERPROFILE%\p4tickets.txt on Windows, and
    # the official Perforce source (ticket.cc)
    # writes each line as port=user:ticket. The
    # dummy 32-char hex ticket (the DUMMIES entry
    # above) fires the dedicated perforce_ticket
    # pattern (count=1 per file); the
    # (".p4tickets", "perforce_ticket") and
    # ("p4tickets.txt", "perforce_ticket") EXPECTED
    # pairs are added with this target.
    (root / ".p4tickets").write_text(
        "perforce.example.com:1666=testuser:" + DUMMIES["perforce_ticket"] + "\n",
        encoding="utf-8")
    (root / "p4tickets.txt").write_text(
        "perforce.example.com:1666=testuser:" + DUMMIES["perforce_ticket"] + "\n",
        encoding="utf-8")

    # --- Solana CLI (solana):
    # ~/.config/solana/id.json
    # Per the official Solana documentation, the
    # default keypair path is ~/.config/solana/
    # id.json and the keypair file is stored as
    # insecure plain text: a JSON array of the 64
    # keypair bytes. The dummy byte array (the
    # DUMMIES entry above) fires the dedicated
    # solana_keypair_secret pattern (count=1); the
    # ("id.json", "solana_keypair_secret") EXPECTED
    # pair is added with this target.
    (root / ".config" / "solana").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "solana" / "id.json").write_text(
        DUMMIES["solana_keypair_secret"] + "\n",
        encoding="utf-8")

    # --- 1Password CLI (onepassword-cli):
    # ~/.config/op/config
    # Per the official 1Password Developer
    # documentation, the CLI configuration file is
    # in one of ~/.op/config, ~/.config/op/config
    # or ~/.config/.op/config, and holds a manually
    # added account's Secret Key in plaintext under
    # accounts[].accountKey. The dummy secret key
    # (the existing DUMMIES entry, reused) fires the
    # existing onepassword_secret_key pattern
    # (count=1); the ("config",
    # "onepassword_secret_key") EXPECTED pair is
    # added with this target.
    (root / ".config" / "op").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "op" / "config").write_text(
        "{\n"
        '  "latest_signin": "my",\n'
        '  "accounts": [\n'
        "    {\n"
        '      "shorthand": "my",\n'
        '      "domain": "my.1password.com",\n'
        '      "url": "https://my.1password.com",\n'
        '      "email": "user@example.com",\n'
        '      "accountKey": "' + DUMMIES["onepassword_secret_key"] + '"\n'
        "    }\n"
        "  ]\n"
        "}\n",
        encoding="utf-8")

    # --- Zulip (zulip):
    # ~/.zuliprc
    # Per the official Zulip Python API bindings
    # documentation (zulip package readme), the
    # bindings automatically read the API key from
    # ~/.zuliprc, whose [api] section holds the key
    # in plaintext on a `key=` line. The dummy key
    # fires the dedicated zuliprc_api_key pattern;
    # the (".zuliprc", "zuliprc_api_key") EXPECTED
    # pair is new with this target because no other
    # target yields a file named ".zuliprc".
    (root / ".zuliprc").write_text(
        "[api]\n"
        "email = user@example.com\n"
        "key=" + DUMMIES["zuliprc_api_key"] + "\n"
        "site = https://example.zulipchat.com\n",
        encoding="utf-8")

    # --- Depot CLI (depot):
    # ~/.config/depot/depot.yaml
    # Per Depot's official documentation, the CLI
    # resolves the token stored locally via
    # `depot login`, and the official depot/cli
    # source (pkg/config/config.go) fixes that
    # store as depot.yaml in the XDG config
    # directory holding the token in plaintext
    # under the "api_token" field. The dummy token
    # fires the existing generic_assignment
    # pattern; the ("depot.yaml",
    # "generic_assignment") EXPECTED pair is new
    # with this target because no other target
    # yields that file name.
    depot_dir = root / ".config" / "depot"
    depot_dir.mkdir(parents=True, exist_ok=True)
    (depot_dir / "depot.yaml").write_text(
        "api_token: " + DUMMIES["depot_api_token"] + "\n",
        encoding="utf-8")

    # --- Anyscale CLI (anyscale):
    # ~/.anyscale/credentials.json
    # Per Anyscale's official documentation,
    # `anyscale login` stores a user API key in
    # ~/.anyscale/credentials.json, and the
    # official anyscale/terraform-provider-anyscale
    # source (client.go Credentials struct) plus
    # the anyscale/templates install script fix
    # the shape as a JSON object whose "cli_token"
    # field holds the token in plaintext. The
    # dummy token fires the existing
    # generic_assignment pattern; the
    # ("credentials.json", "generic_assignment")
    # EXPECTED pair already exists via other
    # credentials.json fixtures, so none is added.
    anyscale_dir = root / ".anyscale"
    anyscale_dir.mkdir(parents=True, exist_ok=True)
    (anyscale_dir / "credentials.json").write_text(
        "{\n"
        '    "cli_token": "' + DUMMIES["anyscale_cli_token"] + '"\n'
        "}\n",
        encoding="utf-8")

    # --- Coder CLI (coder): ~/.config/coderv2/session
    # Per the official coder/coder source
    # (cli/config/file.go Root.Session() and
    # cli/sessionstore's File backend), the
    # file-based session store writes the session
    # token raw into the "session" file of the
    # coderv2 config directory. The dummy token
    # fires the new coder_session_token pattern;
    # the ("session", "coder_session_token")
    # EXPECTED pair is new with this target
    # because no other target yields that pattern.
    coder_dir = root / ".config" / "coderv2"
    coder_dir.mkdir(parents=True, exist_ok=True)
    (coder_dir / "session").write_text(
        DUMMIES["coder_session_token"] + "\n",
        encoding="utf-8")

    # --- xurl CLI (xurl): ~/.xurl/auth.yml
    # Per the official xurl README ("Token
    # Storage"), ~/.xurl/auth.yml stores each
    # app's client_secret, per-user oauth2
    # access_token / refresh_token values and
    # the app-only bearer token as plaintext
    # YAML. The dummy secret and oauth2 tokens
    # fire the existing generic_assignment
    # pattern and the dummy bearer value fires
    # the new xurl_bearer_token pattern; the
    # ("auth.yml", "xurl_bearer_token") EXPECTED
    # pair is new with this target because no
    # other target yields that pattern.
    xurl_dir = root / ".xurl"
    xurl_dir.mkdir(parents=True, exist_ok=True)
    (xurl_dir / "auth.yml").write_text(
        "apps:\n"
        "  my-app:\n"
        "    client_id: XurlDummyClientId1234567890\n"
        "    client_secret: " + DUMMIES["xurl_client_secret"] + "\n"
        "    redirect_uri: http://localhost:8080/callback\n"
        "    default_user: alice\n"
        "    oauth2_tokens:\n"
        "      alice:\n"
        "        type: oauth2\n"
        "        oauth2:\n"
        "          access_token: \"" + DUMMIES["xurl_access_token"] + "\"\n"
        "          refresh_token: \"" + DUMMIES["xurl_access_token"] + "\"\n"
        "          expiration_time: 1234567890\n"
        "    bearer_token:\n"
        "      type: bearer\n"
        "      bearer: \"" + DUMMIES["xurl_bearer_token"] + "\"\n"
        "default_app: my-app\n",
        encoding="utf-8")

    # --- Acquia CLI (acquia): ~/.acquia/cloud_api.conf
    # Per the official Acquia CLI documentation,
    # `acli auth:login` stores the API key and
    # secret in cloud_api.conf in the CLI config
    # directory (~/.acquia, or ~/.config/acquia).
    # The dummy secret fires the existing
    # generic_assignment pattern; the
    # ("cloud_api.conf", "generic_assignment")
    # EXPECTED pair is new with this target
    # because no other target yields that file
    # name.
    acquia_dir = root / ".acquia"
    acquia_dir.mkdir(parents=True, exist_ok=True)
    (acquia_dir / "cloud_api.conf").write_text(
        '{\n'
        '  "acli_key": "' + DUMMIES["acquia_key"] + '",\n'
        '  "acli_secret": "' + DUMMIES["acquia_secret"] + '"\n'
        '}\n',
        encoding="utf-8")

    # --- mkcert (mkcert): ~/.local/share/mkcert/rootCA-key.pem
    # mkcert stores its local root CA in the CAROOT
    # directory; rootCA-key.pem is the CA private
    # key, an unencrypted PKCS#8 PEM file. The
    # dummy key body fires the existing
    # private_key_block pattern; the
    # ("rootCA-key.pem", "private_key_block")
    # EXPECTED pair is new with this target
    # because no other target yields that file
    # name. The companion rootCA.pem certificate
    # is public material and is not planted: the
    # dedicated test pins that a certificate-only
    # directory does not fire.
    mkcert_dir = root / ".local" / "share" / "mkcert"
    mkcert_dir.mkdir(parents=True, exist_ok=True)
    (mkcert_dir / "rootCA-key.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\n"
        + DUMMIES["mkcert_ca_key_body"] + "\n"
        "-----END PRIVATE KEY-----\n",
        encoding="utf-8")

    # --- Insomnia (insomnia): ~/.config/Insomnia/insomnia.*.db
    # Insomnia stores workspaces, requests and
    # environments in NeDB database files (one
    # JSON document per line) under the Electron
    # userData directory. Environment variables
    # live in the `data` object of
    # insomnia.Environment.db; request
    # authentication lives in
    # insomnia.Request.db. The dummy values fire
    # the existing generic_assignment pattern;
    # the ("insomnia.Environment.db",
    # "generic_assignment") and
    # ("insomnia.Request.db",
    # "generic_assignment") EXPECTED pairs are
    # new with this target because no other
    # target yields those file names.
    insomnia_dir = root / ".config" / "Insomnia"
    insomnia_dir.mkdir(parents=True, exist_ok=True)
    (insomnia_dir / "insomnia.Environment.db").write_text(
        '{"_id": "env_1", "name": "Production", "data": {"api_key": "' + DUMMIES["insomnia_env_api_key"] + '", "base_url": "https://api.example.com"}}\n',
        encoding="utf-8")
    (insomnia_dir / "insomnia.Request.db").write_text(
        '{"_id": "req_1", "name": "Get Users", "url": "https://api.example.com/users", "method": "GET", "authentication": {"type": "bearer", "token": "' + DUMMIES["insomnia_request_token"] + '"}}\n',
        encoding="utf-8")

    # --- Qovery CLI (qovery): ~/.qovery/context.json
    # Per the official Qovery CLI documentation,
    # the CLI stores configuration in
    # ~/.qovery/context.json, and the CLI's
    # QoveryContext struct serializes the access
    # token as `access_token` and the refresh
    # token as `refresh_token` in that file. The
    # dummy tokens fire the existing
    # generic_assignment pattern; the
    # ("context.json", "generic_assignment")
    # EXPECTED pair is new with this target
    # because no other target yields that file
    # name.
    qovery_dir = root / ".qovery"
    qovery_dir.mkdir(parents=True, exist_ok=True)
    (qovery_dir / "context.json").write_text(
        '{\n'
        '  "access_token": "' + DUMMIES["qovery_access_token"] + '",\n'
        '  "access_token_expiration": "2026-12-25T00:00:00Z",\n'
        '  "refresh_token": "' + DUMMIES["qovery_refresh_token"] + '",\n'
        '  "organization_id": "123e4567-e89b-12d3-a456-426614174000"\n'
        '}\n',
        encoding="utf-8")

    # --- Northflank CLI (northflank): ~/.northflank/config.json
    # Per the official Northflank CLI
    # documentation, `northflank login` prompts
    # for an API token and creates a context, and
    # the persisted config lives at
    # ~/.northflank/config.json with the contexts
    # caching the auth info. The dummy token
    # fires the existing generic_assignment
    # pattern; the ("config.json",
    # "generic_assignment") EXPECTED pair already
    # exists from other targets, so no new pair
    # is added with this target.
    northflank_dir = root / ".northflank"
    northflank_dir.mkdir(parents=True, exist_ok=True)
    (northflank_dir / "config.json").write_text(
        '{\n'
        '  "contexts": [\n'
        '    {"name": "default", "apiToken": "' + DUMMIES["northflank_token"] + '"}\n'
        '  ]\n'
        '}\n',
        encoding="utf-8")

    # --- Koyeb CLI (koyeb): ~/.koyeb.yaml
    # Per the official Koyeb CLI README, `koyeb
    # login` creates a new configuration file in
    # ~/.koyeb.yaml and prompts for the personal
    # access token, which the CLI's login source
    # stores under the `token` key (the token is
    # validated to be exactly 64 characters long).
    # The dummy token fires the existing
    # generic_assignment pattern; the
    # (".koyeb.yaml", "generic_assignment")
    # EXPECTED pair is new with this target because
    # no other target yields that file name.
    (root / ".koyeb.yaml").write_text(
        'token: ' + DUMMIES["koyeb_token"] + '\n',
        encoding="utf-8")

    # --- Daytona (daytona): ~/.config/daytona/config.json
    # Per the official Daytona documentation, the
    # CLI profile (API URL plus an API key or a JWT
    # token) is saved in config.json in the Daytona
    # config directory, with the token in the
    # api.token.accessToken field. The
    # ("config.json", "generic_assignment") EXPECTED
    # pair already exists from other targets, so no
    # new pair is added with this target (runpod /
    # spacectl precedent). The accessToken field
    # also fires the existing convex_access_token
    # pattern, whose ("config.json",
    # "convex_access_token") pair likewise already
    # exists from the convex target.
    daytona_dir = root / ".config" / "daytona"
    daytona_dir.mkdir(parents=True, exist_ok=True)
    (daytona_dir / "config.json").write_text(
        '{\n'
        '  "activeProfile": "default",\n'
        '  "profiles": [\n'
        '    {"id": "default", "name": "default",\n'
        '     "api": {"url": "https://api.daytona.com",\n'
        '             "token": {"accessToken": "' + DUMMIES["daytona_access_token"] + '"}}}\n'
        '  ]\n'
        '}\n',
        encoding="utf-8")

    # --- RunPod (runpod): ~/.runpod/config.toml
    # Per the official RunPod documentation, the
    # API key saved by runpodctl config / doctor /
    # login sits in plaintext TOML in
    # ~/.runpod/config.toml. The ("config.toml",
    # "generic_assignment") EXPECTED pair already
    # exists from other targets, so no new pair is
    # added with this target (spacectl / conan
    # precedent).
    runpod_dir = root / ".runpod"
    runpod_dir.mkdir(parents=True, exist_ok=True)
    (runpod_dir / "config.toml").write_text(
        'apikey = "' + DUMMIES["runpod_api_key"] + '"\n'
        'apiUrl = "https://api.runpod.io/graphql"\n'
        'restApiUrl = "https://api.runpod.io/v2"\n',
        encoding="utf-8")

    # --- spacectl (spacectl): ~/.spacelift/config.json
    # Per the official Spacelift documentation and
    # the spacectl session package reference, the
    # profiles stored under ~/.spacelift hold their
    # credentials (key_secret / access_token) in
    # plaintext JSON. The ("config.json",
    # "generic_assignment") EXPECTED pair already
    # exists from other targets, so no new pair is
    # added with this target (regctl / spotdl / k6 /
    # conan precedent).
    spacectl_dir = root / ".spacelift"
    spacectl_dir.mkdir(parents=True, exist_ok=True)
    (spacectl_dir / "config.json").write_text(
        "{\n"
        '    "profiles": [\n'
        "        {\n"
        '            "alias": "my-account",\n'
        '            "credentials": {\n'
        '                "type": 1,\n'
        '                "endpoint": "https://example.app.spacelift.io",\n'
        '                "key_id": "01EXAMPLEKEYID",\n'
        '                "key_secret": "' + DUMMIES["spacectl_key_secret"] + '"\n'
        "            }\n"
        "        },\n"
        "        {\n"
        '            "alias": "token-account",\n'
        '            "credentials": {\n'
        '                "type": 3,\n'
        '                "endpoint": "https://example.app.spacelift.io",\n'
        '                "access_token": "' + DUMMIES["spacectl_access_token"] + '"\n'
        "            }\n"
        "        }\n"
        "    ],\n"
        '    "current_profile": "my-account"\n'
        "}\n",
        encoding="utf-8")

    # --- Conan (conan): ~/.conan2/credentials.json
    # Per the official Conan documentation, a
    # credentials.json file put in the Conan cache
    # (default home ~/.conan2) holds remote
    # credentials as remote / user / password entries
    # in plaintext JSON. The ("credentials.json",
    # "generic_assignment") EXPECTED pair already
    # exists from other targets, so no new pair is
    # added with this target (regctl / spotdl / k6
    # precedent).
    (root / ".conan2").mkdir(parents=True, exist_ok=True)
    (root / ".conan2" / "credentials.json").write_text(
        "{\n"
        '    "credentials": [\n'
        "        {\n"
        '            "remote": "default",\n'
        '            "user": "fixtureuser",\n'
        '            "password": "' + DUMMIES["conan_password"] + '"\n'
        "        }\n"
        "    ]\n"
        "}\n",
        encoding="utf-8")

    # --- Grafana k6 (k6): ~/.config/k6/config.json
    # Per the official Grafana k6 documentation, the
    # default config file config.json holds the Grafana
    # Cloud API token (collectors.cloud.token) in
    # plaintext JSON after `k6 cloud login`. The
    # ("config.json", "generic_assignment") EXPECTED
    # pair already exists from other targets, so no new
    # pair is added with this target (regctl / spotdl
    # precedent).
    (root / ".config" / "k6").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "k6" / "config.json").write_text(
        "{\n"
        '  "collectors": {\n'
        '    "cloud": {\n'
        '      "token": "' + DUMMIES["k6_token"] + '"\n'
        "    }\n"
        "  }\n"
        "}\n",
        encoding="utf-8")

    # --- Bundler (bundler): ~/.bundle/config
    # Per the official bundle config documentation, the
    # global config ~/.bundle/config holds gem source
    # credentials as BUNDLE_<HOST>: "user:password".
    # The ("config", "bundler_source_credentials")
    # EXPECTED pair is added with this target; the file
    # name "config" is unique among the fixture files
    # for this pattern.
    (root / ".bundle").mkdir(parents=True, exist_ok=True)
    (root / ".bundle" / "config").write_text(
        "---\n"
        'BUNDLE_GEMS__EXAMPLE__COM: "fixtureuser:' + DUMMIES["bundler_password"] + '"\n'
        'BUNDLE_PATH: "vendor/bundle"\n',
        encoding="utf-8")

    # --- zrok (zrok): ~/.zrok/environment.json
    # Per the official zrok documentation, `zrok enable
    # <account_token>` persists the environment as
    # ~/.zrok/environment.json, whose JSON holds the
    # plaintext account token in the zrok_token field.
    # The ("environment.json", "generic_assignment")
    # EXPECTED pair is added with this target; the file
    # name is unique among the fixture files.
    zrok_dir = root / ".zrok"
    zrok_dir.mkdir(parents=True, exist_ok=True)
    (zrok_dir / "environment.json").write_text(
        "{\"zrok_token\": \"" + DUMMIES["zrok_token"] + "\", "
        "\"ziti_identity\": \"default\", "
        "\"api_endpoint\": \"https://api.zrok.io\"}\n",
        encoding="utf-8")

    # --- gotify (gotify): ~/.config/gotify/cli.json
    # Per the gotify/cli README, the CLI config cli.json
    # (~/.config/gotify/cli.json) holds a plaintext
    # application token and the server url. The
    # ("cli.json", "generic_assignment") EXPECTED pair is
    # added with this target; the file name is shared with
    # the witsy fixture (github_token_classic pair).
    gotify_dir = root / ".config" / "gotify"
    gotify_dir.mkdir(parents=True, exist_ok=True)
    (gotify_dir / "cli.json").write_text(
        "{\"token\": \"" + DUMMIES["gotify_token"] + "\", "
        "\"url\": \"https://gotify.example.org\"}\n",
        encoding="utf-8")

    # --- ntfy (ntfy): ~/.config/ntfy/client.yml
    # Per ntfy's official CLI documentation, the client
    # config client.yml (~/.config/ntfy/client.yml on
    # Linux) can hold default-token in plaintext YAML.
    # The ("client.yml", "generic_assignment") EXPECTED
    # pair is added with this target because the file
    # name "client.yml" is unique to it among the
    # fixture files.
    ntfy_dir = root / ".config" / "ntfy"
    ntfy_dir.mkdir(parents=True, exist_ok=True)
    (ntfy_dir / "client.yml").write_text(
        "default-host: https://ntfy.example.org\n"
        "default-token: " + DUMMIES["ntfy_token"] + "\n",
        encoding="utf-8")

    # --- immich (immich): ~/.config/immich/auth.yml
    # Per Immich's official CLI documentation, `immich
    # login <url> <key>` stores the credentials in an
    # auth.yml file in the configuration directory,
    # which defaults to ~/.config/immich/. The
    # ("auth.yml", "generic_assignment") and
    # ("auth.yml", "nzbhydra_api_key") EXPECTED pairs
    # are added with this target because the file name
    # "auth.yml" is unique to it among the fixture
    # files; the nzbhydra_api_key pair records that
    # pattern's pre-existing incidental firing on an
    # apiKey assignment (same approach as jupyter).
    immich_dir = root / ".config" / "immich"
    immich_dir.mkdir(parents=True, exist_ok=True)
    (immich_dir / "auth.yml").write_text(
        "url: http://192.168.1.216:2283/api\n"
        "apiKey: " + DUMMIES["immich_api_key"] + "\n",
        encoding="utf-8")

    # --- karakeep (karakeep): ~/.config/karakeep/config.json
    # Per Karakeep's official CLI documentation, `karakeep
    # auth init` writes the server address and API key to
    # ~/.config/karakeep/config.json (when XDG_CONFIG_HOME
    # is unset) as plaintext JSON. The ("config.json",
    # "generic_assignment") EXPECTED pair already exists
    # in the fixture set via other targets, so no new pair
    # is added; the dedicated --only karakeep test carries
    # the mutation check.
    karakeep_dir = root / ".config" / "karakeep"
    karakeep_dir.mkdir(parents=True, exist_ok=True)
    (karakeep_dir / "config.json").write_text(
        "{\n"
        "  \"address\": \"https://cloud.karakeep.com\",\n"
        "  \"apiKey\": \"" + DUMMIES["karakeep_api_key"] + "\"\n"
        "}\n",
        encoding="utf-8")

    # --- suwayomi (suwayomi): ~/.local/share/Tachidesk/server.conf
    # Per Suwayomi-Server's official documentation (wiki:
    # "The Data Directory" and "Configuring Suwayomi-Server"
    # pages), the server configuration file server.conf
    # lives in the data directory (default
    # ~/.local/share/Tachidesk on Unix/Linux) and holds the
    # login password (server.authPassword) and the SOCKS
    # proxy password (server.socksProxyPassword) in
    # plaintext HOCON. The ("server.conf",
    # "generic_assignment") EXPECTED pair is added with
    # this target because the file name is unique to it
    # among the fixture files.
    suwayomi_dir = root / ".local" / "share" / "Tachidesk"
    suwayomi_dir.mkdir(parents=True, exist_ok=True)
    (suwayomi_dir / "server.conf").write_text(
        "server.ip = \"0.0.0.0\"\n"
        "server.port = 4567\n"
        "server.authMode = \"basic_auth\"\n"
        "server.authUsername = \"suwayomi-user\"\n"
        "server.authPassword = \"" + DUMMIES["suwayomi_auth_password"] + "\"\n"
        "server.socksProxyEnabled = true\n"
        "server.socksProxyPassword = \"" + DUMMIES["suwayomi_socks_proxy_password"] + "\"\n",
        encoding="utf-8")

    # --- jupyter (jupyter): ~/.jupyter/jupyter_server_config.py / .json
    # Per Jupyter Server's official documentation
    # ("Running a public Jupyter Server" and "Security in
    # the Jupyter Server" pages), the server configuration
    # files live in ~/.jupyter: a persistent token can be
    # set in configuration in plaintext
    # (`c.ServerApp.token = '...'`), and the password is
    # recorded as an argon2 hash in
    # jupyter_server_config.json (by `jupyter server
    # password`) or in jupyter_server_config.py (added
    # manually). The EXPECTED pairs added with this target
    # are (jupyter_server_config.py, generic_assignment /
    # jupyter_config_token / jupyter_config_password) and
    # (jupyter_server_config.json, generic_assignment /
    # gallerydl_password / jupyter_config_token /
    # jupyter_config_password) because both file names are
    # unique to it among the fixture files; the
    # gallerydl_password pair records that pattern's
    # pre-existing incidental firing on the JSON password
    # value.
    jupyter_dir = root / ".jupyter"
    jupyter_dir.mkdir(parents=True, exist_ok=True)
    _jupyter_pw = ("argon2:$argon2id$v=19$m=10240,t=10,p=8$"
                   + DUMMIES["jupyter_password_salt"] + "$"
                   + DUMMIES["jupyter_password_hash"])
    (jupyter_dir / "jupyter_server_config.py").write_text(
        "c = get_config()\n"
        "c.ServerApp.token = '" + DUMMIES["jupyter_token"] + "'\n"
        "c.ServerApp.password = u'" + _jupyter_pw + "'\n"
        "c.ServerApp.port = 8888\n",
        encoding="utf-8")
    (jupyter_dir / "jupyter_server_config.json").write_text(
        json.dumps({"ServerApp": {"token": DUMMIES["jupyter_token"],
                                  "password": _jupyter_pw}},
                   indent=2) + "\n",
        encoding="utf-8")

    # --- duplicati (duplicati): ~/.config/Duplicati/Duplicati-server.sqlite
    # Per Duplicati's official documentation ("The
    # server database" page), all configuration data is
    # stored in the SQLite file Duplicati-server.sqlite
    # (default Linux location ~/.config/Duplicati) and
    # the database can contain secrets such as the
    # backup encryption passphrase and the connection
    # credentials, unencrypted when no field-encryption
    # key is in effect. Backup options are stored as
    # Name/Value rows. The
    # ("Duplicati-server.sqlite", "aws_access_key_id")
    # and ("Duplicati-server.sqlite",
    # "duplicati_option_secret") EXPECTED pairs are
    # added with this target because the file name
    # "Duplicati-server.sqlite" is unique to it among
    # the fixture files.
    duplicati_dir = root / ".config" / "Duplicati"
    duplicati_dir.mkdir(parents=True, exist_ok=True)
    _duplicati_conn = sqlite3.connect(duplicati_dir / "Duplicati-server.sqlite")
    _duplicati_conn.execute(
        "CREATE TABLE Option (BackupID INTEGER, FilterID INTEGER, Name TEXT, Value TEXT)")
    _duplicati_conn.executemany(
        "INSERT INTO Option VALUES (?, ?, ?, ?)",
        [
            (1, 0, "passphrase", DUMMIES["duplicati_passphrase"]),
            (1, 0, "aws-access-key-id", DUMMIES["duplicati_s3_access_key_id"]),
            (1, 0, "aws-secret-access-key", DUMMIES["duplicati_s3_secret_access_key"]),
            (1, 0, "ftp-password", DUMMIES["duplicati_ftp_password"]),
            (1, 0, "ssh-password", DUMMIES["duplicati_ssh_password"]),
            (1, 0, "authid", DUMMIES["duplicati_authid"]),
        ])
    _duplicati_conn.commit()
    _duplicati_conn.close()

    # --- rustic (rustic): ~/.config/rustic/rustic.toml
    # Per rustic's official documentation ("Configuration
    # File" page), profile files are searched in the
    # user's rustic config dir (on unix typically
    # ~/.config/rustic) and the default file is
    # rustic.toml; the project's official full config
    # example shows plaintext credentials in that file
    # ([global] prometheus-pass, the [repository] key
    # and password, and backend options such as S3
    # access_key_id / secret_access_key). The
    # ("rustic.toml", "generic_assignment"),
    # ("rustic.toml", "aws_access_key_id") and
    # ("rustic.toml", "rustic_config_secret") EXPECTED
    # pairs are added with this target because the file
    # name "rustic.toml" is unique to it among the
    # fixture files.
    rustic_dir = root / ".config" / "rustic"
    rustic_dir.mkdir(parents=True, exist_ok=True)
    (rustic_dir / "rustic.toml").write_text(
        '[global]\n'
        'prometheus-pass = "' + DUMMIES["rustic_prometheus_pass"] + '"\n'
        '\n'
        '[repository]\n'
        'repository = "opendal:s3"\n'
        'password = "' + DUMMIES["rustic_repository_password"] + '"\n'
        'key = \'{"mac":{"k":"' + DUMMIES["rustic_repository_key_mac"] + '","r":"' + DUMMIES["rustic_repository_key_random"] + '"},"encrypt":"' + DUMMIES["rustic_repository_key_encrypt"] + '"}\'\n'
        '\n'
        '[repository.options]\n'
        'bucket = "fixture-bucket"\n'
        'access_key_id = "' + DUMMIES["rustic_s3_access_key_id"] + '"\n'
        'secret_access_key = "' + DUMMIES["rustic_s3_secret_access_key"] + '"\n',
        encoding="utf-8")

    # --- autorestic (autorestic): ~/.autorestic.yml
    # Per autorestic's documentation, the per-user
    # configuration file can live at ~/.autorestic.yml;
    # a backend entry holds a plaintext `key:` (the
    # restic repository encryption key) and an env map
    # can hold AWS keys in plaintext. The
    # (".autorestic.yml", "generic_assignment"),
    # (".autorestic.yml", "aws_access_key_id") and
    # (".autorestic.yml", "autorestic_backend_key")
    # EXPECTED pairs are added with this target because
    # the file name is unique to it among the fixture
    # files.
    (root / ".autorestic.yml").write_text(
        'version: "2"\n'
        "\n"
        "locations:\n"
        "  documents:\n"
        '    from: "/home/fixture/Documents"\n'
        "    to: remote\n"
        "\n"
        "backends:\n"
        "  remote:\n"
        "    type: s3\n"
        '    path: "s3:s3.example.com/fixture-bucket"\n'
        '    key: "' + DUMMIES["autorestic_backend_key"] + '"\n'
        "    env:\n"
        "      AWS_ACCESS_KEY_ID: " + DUMMIES["autorestic_aws_access_key_id"] + "\n"
        "      AWS_SECRET_ACCESS_KEY: " + DUMMIES["autorestic_aws_secret_access_key"] + "\n",
        encoding="utf-8")

    # --- beets (beets): ~/.config/beets/config.yaml
    # Per beets' official documentation, the config at
    # ~/.config/beets/config.yaml holds plugin credentials
    # in plaintext YAML (discogs user_token, spotify
    # client_secret). The ("config.yaml",
    # "generic_assignment") EXPECTED pair already exists
    # via other targets, so the dedicated --only beets
    # test carries the mutation check.
    beets_dir = root / ".config" / "beets"
    beets_dir.mkdir(parents=True, exist_ok=True)
    (beets_dir / "config.yaml").write_text(
        "discogs:\n"
        "    user_token: " + DUMMIES["beets_discogs_user_token"] + "\n"
        "spotify:\n"
        "    client_secret: " + DUMMIES["beets_spotify_client_secret"] + "\n",
        encoding="utf-8")

    # --- pet (pet): ~/.config/pet/config.toml
    # Per pet's official documentation, the config at
    # ~/.config/pet/config.toml holds the Gist and
    # GitLab sync access tokens in plaintext TOML.
    # The ("config.toml", "generic_assignment")
    # EXPECTED pair already exists via other targets,
    # so the dedicated --only pet test carries the
    # mutation check.
    pet_dir = root / ".config" / "pet"
    pet_dir.mkdir(parents=True, exist_ok=True)
    (pet_dir / "config.toml").write_text(
        "[Gist]\n"
        "access_token = \"" + DUMMIES["pet_gist_access_token"] + "\"\n"
        "[GitLab]\n"
        "access_token = \"" + DUMMIES["pet_gitlab_access_token"] + "\"\n",
        encoding="utf-8")

    # --- mise (mise): ~/.config/mise/config.toml
    # Per mise's official documentation, the global
    # config at ~/.config/mise/config.toml holds the
    # user's own variables in its [env] table in
    # plaintext TOML. The ("config.toml",
    # "generic_assignment") EXPECTED pair already
    # exists via other targets, so the dedicated
    # --only mise test carries the mutation check.
    mise_dir = root / ".config" / "mise"
    mise_dir.mkdir(parents=True, exist_ok=True)
    (mise_dir / "config.toml").write_text(
        "[env]\n"
        "EXAMPLE_API_TOKEN = \"" + DUMMIES["mise_env_api_token"] + "\"\n"
        "EXAMPLE_API_KEY = \"" + DUMMIES["mise_env_api_key"] + "\"\n",
        encoding="utf-8")

    # --- grype (grype): ~/.grype.yaml
    # Per Anchore's official Grype documentation,
    # the home config at ~/.grype.yaml stores
    # per-registry passwords and tokens in
    # plaintext YAML. The (".grype.yaml",
    # "generic_assignment") EXPECTED pair is
    # added with this target because the file
    # name is unique to Grype.
    (root / ".grype.yaml").write_text(
        "registry:\n"
        "  auth:\n"
        "    - authority: registry.example.invalid\n"
        "      username: alice\n"
        "      password: " + DUMMIES["grype_registry_password"] + "\n"
        "    - authority: ghcr.example.invalid\n"
        "      token: " + DUMMIES["grype_registry_token"] + "\n",
        encoding="utf-8")

    # --- syft (syft): ~/.syft.yaml
    # Per Anchore's official Syft documentation,
    # the home config at ~/.syft.yaml stores
    # per-registry passwords and tokens in
    # plaintext YAML. The (".syft.yaml",
    # "generic_assignment") EXPECTED pair is
    # added with this target because the file
    # name is unique to Syft.
    (root / ".syft.yaml").write_text(
        "registry:\n"
        "  auth:\n"
        "    - authority: registry.example.invalid\n"
        "      username: alice\n"
        "      password: " + DUMMIES["syft_registry_password"] + "\n"
        "    - authority: ghcr.example.invalid\n"
        "      token: " + DUMMIES["syft_registry_token"] + "\n",
        encoding="utf-8")

    # --- earthly (earthly): ~/.earthly/config.yml
    # Per Earthly's official documentation, the
    # global config at ~/.earthly/config.yml stores
    # per-site Git HTTPS passwords in plaintext
    # YAML. The ("config.yml",
    # "generic_assignment") EXPECTED pair already
    # exists via other targets, so the dedicated
    # --only earthly test carries the mutation
    # check.
    earthly_dir = root / ".earthly"
    earthly_dir.mkdir(parents=True, exist_ok=True)
    (earthly_dir / "config.yml").write_text(
        "global:\n"
        "    cache_size_mb: 20000\n"
        "git:\n"
        "    github.com:\n"
        "        auth: https\n"
        "        user: alice\n"
        "        password: " + DUMMIES["earthly_github_password"] + "\n"
        "    gitlab.example.invalid:\n"
        "        auth: https\n"
        "        user: bob\n"
        "        password: " + DUMMIES["earthly_gitlab_password"] + "\n",
        encoding="utf-8")

    # --- dvc (dvc): ~/.config/dvc/config
    # Per DVC's official documentation, the user
    # (global) config persists remote credentials
    # (S3 secret_access_key, WebDAV password) in
    # plaintext INI. The ("config",
    # "generic_assignment") EXPECTED pair already
    # exists via other targets, so the dedicated
    # --only dvc test carries the mutation check.
    dvc_dir = root / ".config" / "dvc"
    dvc_dir.mkdir(parents=True, exist_ok=True)
    (dvc_dir / "config").write_text(
        "[core]\n"
        "    remote = prod\n"
        "['remote \"prod\"']\n"
        "    url = s3://bucket.example.invalid/dvc\n"
        "    access_key_id = AKIAFIXTUREKEY00001\n"
        "    secret_access_key = " + DUMMIES["dvc_s3_secret_key"] + "\n"
        "['remote \"webdav\"']\n"
        "    url = https://dav.example.invalid/data\n"
        "    user = appuser\n"
        "    password = " + DUMMIES["dvc_webdav_password"] + "\n",
        encoding="utf-8")

    # --- rpk (rpk): ~/.config/rpk/rpk.yaml
    # Per Redpanda's official rpk documentation,
    # profiles persist SASL and schema registry
    # passwords in rpk.yaml in plaintext. The
    # ("rpk.yaml", ...) EXPECTED pair is added with
    # this target because the file name is unique
    # to rpk.
    rpk_dir = root / ".config" / "rpk"
    rpk_dir.mkdir(parents=True, exist_ok=True)
    (rpk_dir / "rpk.yaml").write_text(
        "version: 6\n"
        "current_profile: prod\n"
        "profiles:\n"
        "    - name: prod\n"
        "      kafka_api:\n"
        "        brokers:\n"
        "            - broker.example.invalid:9092\n"
        "        sasl:\n"
        "            user: appuser\n"
        "            password: " + DUMMIES["rpk_kafka_password"] + "\n"
        "            mechanism: SCRAM-SHA-256\n"
        "      schema_registry:\n"
        "        hosts:\n"
        "            - https://schema.example.invalid\n"
        "        user: sruser\n"
        "        password: " + DUMMIES["rpk_registry_password"] + "\n",
        encoding="utf-8")

    # --- gftp (gftp): ~/.gftp/bookmarks
    # Per the gFTP Users Guide, each bookmark is an
    # INI-like section with hostname/username/password
    # lines; the password is stored as a password= line.
    gftp_dir = root / ".gftp"
    gftp_dir.mkdir(parents=True, exist_ok=True)
    (gftp_dir / "bookmarks").write_text(
        "[General Sites/testsite]\n"
        "hostname=ftp.example.invalid\n"
        "port=21\n"
        "protocol=FTP\n"
        "username=testuser\n"
        "password=" + DUMMIES["gftp_password"] + "\n"
        "account=\n",
        encoding="utf-8",
    )

    # --- aria2 (aria2): ~/.aria2/aria2.conf and
    # ~/.config/aria2/aria2.conf
    # Per the aria2 manual (aria2c(1) FILES section),
    # aria2 checks the legacy ~/.aria2/aria2.conf first
    # and otherwise parses $XDG_CONFIG_HOME/aria2/
    # aria2.conf; the manual warns the file may hold
    # confidential user/password information and
    # recommends chmod 600. rpc-secret and
    # http-proxy-passwd are plain-text credentials.
    (root / ".aria2").mkdir(parents=True, exist_ok=True)
    (root / ".aria2" / "aria2.conf").write_text(
        "rpc-secret=" + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )
    (root / ".config" / "aria2").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "aria2" / "aria2.conf").write_text(
        "http-proxy-passwd=" + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- qbittorrent (qbittorrent): ~/.config/qBittorrent/qBittorrent.conf
    # Per the Gentoo wiki verified 2026-12-12, the
    # main configuration file is
    # ~/.config/qBittorrent/qBittorrent.conf and the
    # WebUI password hash is the [Preferences]
    # WebUI\Password_PBKDF2 @ByteArray value.
    (root / ".config" / "qBittorrent").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "qBittorrent" / "qBittorrent.conf").write_text(
        "[Preferences]\nWebUI\\Password_PBKDF2=\"@ByteArray(" + DUMMIES["qbittorrent_password_hash"] + ")\"\n",
        encoding="utf-8",
    )

    # --- transmission (transmission): ~/.config/transmission/settings.json
    # Per the guides verified 2026-12-12, the
    # configuration file is settings.json and the
    # RPC password is the "rpc-password" value,
    # stored after a restart as a salted hash in
    # {...} form.
    (root / ".config" / "transmission").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "transmission" / "settings.json").write_text(
        "{\n\"rpc-password\": \"" + DUMMIES["transmission_rpc_password"] + "\"\n}\n",
        encoding="utf-8",
    )

    # --- jackett (jackett): ~/.config/Jackett/ServerConfig.json
    # Per the install guides verified 2026-12-12, the
    # Linux config file is ~/.config/Jackett/ServerConfig.json
    # and the API key is stored as the `APIKey` value.
    (root / ".config" / "Jackett").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Jackett" / "ServerConfig.json").write_text(
        "{\n  \"Port\": 9117,\n  \"APIKey\": \"" + DUMMIES["generic_assignment"] + "\"\n}\n",
        encoding="utf-8",
    )

    # --- syncthing (syncthing): ~/.config/syncthing/config.xml
    # Per the syncthing-config man page verified
    # 2026-12-12, the pre-1.27 config file is
    # ~/.config/syncthing/config.xml and the REST
    # API key is stored in a <gui><apikey> element.
    (root / ".config" / "syncthing").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "syncthing" / "config.xml").write_text(
        "<configuration>\n<gui>\n<apikey>" + DUMMIES["syncthing_api_key"] + "</apikey>\n</gui>\n</configuration>\n",
        encoding="utf-8",
    )

    # --- bazarr (bazarr): ~/.config/Bazarr/config/config.yaml
    # Per the docs verified 2026-12-12, the per-user
    # config file is ~/.config/Bazarr/config/config.yaml
    # and the API key is stored on an apikey: line
    # under the auth section.
    (root / ".config" / "Bazarr" / "config").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Bazarr" / "config" / "config.yaml").write_text(
        "auth:\n  apikey: " + DUMMIES["bazarr_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- tautulli (tautulli): ~/.config/Tautulli/config.ini
    # Per the guides verified 2026-12-12, the
    # per-user config file is
    # ~/.config/Tautulli/config.ini and the API
    # key is stored on an api_key line.
    (root / ".config" / "Tautulli").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Tautulli" / "config.ini").write_text(
        "[General]\napi_key = " + DUMMIES["tautulli_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- readarr (readarr): ~/.config/Readarr/config.xml
    # Per the docs verified 2026-12-12, the Linux
    # config file is ~/.config/Readarr/config.xml and
    # the API key is stored in an <ApiKey> element.
    (root / ".config" / "Readarr").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Readarr" / "config.xml").write_text(
        "<Config>\n<ApiKey>" + DUMMIES["readarr_api_key"] + "</ApiKey>\n</Config>\n",
        encoding="utf-8",
    )

    # --- mylar3 (mylar3): ~/.config/Mylar3/config.ini
    # Per the docs verified 2026-12-12, the Linux
    # config file is ~/.config/Mylar3/config.ini and
    # the API key is stored on an `api_key =` line.
    (root / ".config" / "Mylar3").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Mylar3" / "config.ini").write_text(
        "[General]\napi_key = " + DUMMIES["mylar3_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- whisparr (whisparr): ~/.config/Whisparr/config.xml
    # Per the docs verified 2026-12-12, the config
    # file is config.xml in the AppData folder and
    # the API key is stored in an <ApiKey> element.
    (root / ".config" / "Whisparr").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Whisparr" / "config.xml").write_text(
        "<Config>\n<ApiKey>" + DUMMIES["whisparr_api_key"] + "</ApiKey>\n</Config>\n",
        encoding="utf-8",
    )

    # --- couchpotato (couchpotato): ~/.couchpotato/settings.conf
    # Per the docs verified 2026-12-12, the settings
    # file is settings.conf in the per-user data
    # directory and the API key is stored on an
    # `api_key =` line under the [core] section.
    (root / ".couchpotato").mkdir(parents=True, exist_ok=True)
    (root / ".couchpotato" / "settings.conf").write_text(
        "[core]\napi_key = " + DUMMIES["couchpotato_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- listenarr (listenarr): ~/.config/Listenarr/config/config.json
    # Per QuickBox's Listenarr documentation, the
    # API key Listenarr generates on first start is
    # the top-level ApiKey value of config.json,
    # read back with jq -r .ApiKey.
    (root / ".config" / "Listenarr" / "config").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Listenarr" / "config" / "config.json").write_text(
        '{\n  "ApiKey": "' + DUMMIES["listenarr_api_key"] + '",\n  "Port": 9494\n}\n',
        encoding="utf-8",
    )

    # --- jellyseerr (jellyseerr): ~/.config/Jellyseerr/settings.json
    # Per the Seerr Helm chart and app profiles
    # verified 2026-12-12, the API key Seerr
    # generates is kept in settings.json, which
    # also holds media-server and *arr API keys.
    (root / ".config" / "Jellyseerr").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Jellyseerr" / "settings.json").write_text(
        '{\n  "main": {\n    "apiKey": "' + DUMMIES["jellyseerr_api_key"] + '"\n  }\n}\n',
        encoding="utf-8",
    )

    # --- obsstudio: stream service settings for each profile
    for base, profile in (
        (root / ".config", "First"),
        (root / ".config", "Second"),
        (root / "Library" / "Application Support", "Mac Profile"),
    ):
        profile_dir = base / "obs-studio" / "basic" / "profiles" / profile
        profile_dir.mkdir(parents=True, exist_ok=True)
        (profile_dir / "service.json").write_text(
            '{\n  "type": "rtmp_custom",\n  "settings": {\n'
            '    "server": "rtmp://example.invalid/live",\n'
            '    "key": "' + DUMMIES["obs_stream_key"] + '"\n  }\n}\n',
            encoding="utf-8",
        )

    # --- gallerydl (gallerydl): ~/.config/gallery-dl/config.json
    # Per the gallery-dl.conf man page verified
    # 2026-12-12, the per-user config holds
    # extractor username/password pairs.
    (root / ".config" / "gallery-dl").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "gallery-dl" / "config.json").write_text(
        '{\n  "extractor": {\n    "pixiv": {\n      "username": "fixture-user",\n      "password": "' + DUMMIES["gallerydl_password"] + '"\n    }\n  }\n}\n',
        encoding="utf-8",
    )

    # --- newsboat (newsboat): ~/.newsboat/config
    # Per the newsboat(1) man page verified
    # 2026-12-12, the config file stored next
    # to the urls file holds plaintext
    # *-password options for external feed APIs.
    (root / ".newsboat").mkdir(parents=True, exist_ok=True)
    (root / ".newsboat" / "config").write_text(
        'urls-source "freshrss"\nfreshrss-login "fixture-user"\nfreshrss-password "' + DUMMIES["newsboat_password"] + '"\n',
        encoding="utf-8",
    )

    # --- overseerr (overseerr): ~/.config/Overseerr/settings.json
    # Per guides verified 2026-12-12, the API
    # key is read from
    # config/overseerr/settings.json -> main.apiKey.
    (root / ".config" / "Overseerr").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Overseerr" / "settings.json").write_text(
        '{\n  "main": {\n    "apiKey": "' + DUMMIES["overseerr_api_key"] + '"\n  }\n}\n',
        encoding="utf-8",
    )

    # --- kavita (kavita): ~/.config/Kavita/config/appsettings.json
    # Per Kavita's configuration documentation
    # verified 2026-12-12, server settings are
    # persisted in config/appsettings.json and
    # its TokenKey is the JWT signing key,
    # auto-generated on first boot.
    (root / ".config" / "Kavita" / "config").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Kavita" / "config" / "appsettings.json").write_text(
        '{\n  "TokenKey": "' + DUMMIES["kavita_token_key"] + '",\n  "Port": 5000\n}\n',
        encoding="utf-8",
    )

    # --- Akamai EdgeGrid (akamai): ~/.edgerc
    (root / ".edgerc").write_text(
        "[default]\n"
        "client_secret = " + DUMMIES["akamai_client_secret"] + "\n"
        "access_token = " + DUMMIES["akamai_access_token"] + "\n"
        "client_token = " + DUMMIES["akamai_client_token"] + "\n"
        "# client_secret = comment-only\n"
        "description = client_secret = nested-value\n",
        encoding="utf-8",
    )

    # --- tut (tut): ~/.config/tut/accounts.toml
    # tut stores each logged-in Mastodon account in
    # accounts.toml in its config directory (official
    # source: auth/load.go resolves "accounts.toml",
    # auth/file.go TOML-marshals Account records with
    # ClientSecret / AccessToken string fields). Both
    # secret fields hold the generic_assignment dummy,
    # caught by the existing generic_assignment pattern;
    # the AccessToken line also fires the pre-existing
    # key-anchored convex_access_token pattern. The
    # ("accounts.toml", "generic_assignment") and
    # ("accounts.toml", "convex_access_token") EXPECTED
    # pairs are added with this target because no other
    # target yields a file named "accounts.toml".
    tut_dir = root / ".config" / "tut"
    tut_dir.mkdir(parents=True, exist_ok=True)
    (tut_dir / "accounts.toml").write_text(
        "[[Accounts]]\n"
        "Name = \"me@example.social\"\n"
        "Server = \"https://example.social\"\n"
        "ClientID = \"dummyclientid\"\n"
        "ClientSecret = \"" + DUMMIES["generic_assignment"] + "\"\n"
        "AccessToken = \"" + DUMMIES["generic_assignment"] + "\"\n",
        encoding="utf-8")

    # --- toot: ~/.config/toot/config.json
    (root / ".config" / "toot").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "toot" / "config.json").write_text(
        json.dumps({"users": {
            "first@example.social": {"access_token": DUMMIES["toot_access_token"]},
            "second@example.social": {"access_token": DUMMIES["toot_second_access_token"]},
        }}, indent=2),
        encoding="utf-8",
    )

    # --- legendary (legendary): ~/.config/legendary/user.json
    (root / ".config" / "legendary").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "legendary" / "user.json").write_text(
        json.dumps({
            "access_token": DUMMIES["legendary_access_token"],
            "refresh_token": DUMMIES["legendary_refresh_token"],
            "displayName": "Fixture User",
        }, indent=2),
        encoding="utf-8",
    )

    # --- litecoin: ~/.litecoin/litecoin.conf and
    # --- dogecoin: ~/.dogecoin/dogecoin.conf
    # (Bitcoin Core forks; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("litecoin.conf", "bitcoin_rpcpassword") and
    # ("dogecoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pairs are added with these targets.)
    (root / ".litecoin").mkdir(parents=True, exist_ok=True)
    (root / ".litecoin" / "litecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )
    (root / ".dogecoin").mkdir(parents=True, exist_ok=True)
    (root / ".dogecoin" / "dogecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- zcash: ~/.zcash/zcash.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("zcash.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".zcash").mkdir(parents=True, exist_ok=True)
    (root / ".zcash" / "zcash.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- namecoin: ~/.namecoin/namecoin.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("namecoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".namecoin").mkdir(parents=True, exist_ok=True)
    (root / ".namecoin" / "namecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- dash: ~/.dashcore/dash.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("dash.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".dashcore").mkdir(parents=True, exist_ok=True)
    (root / ".dashcore" / "dash.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- peercoin: ~/.peercoin/peercoin.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("peercoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".peercoin").mkdir(parents=True, exist_ok=True)
    (root / ".peercoin" / "peercoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- vertcoin: ~/.vertcoin/vertcoin.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("vertcoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".vertcoin").mkdir(parents=True, exist_ok=True)
    (root / ".vertcoin" / "vertcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- feathercoin: ~/.feathercoin/feathercoin.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("feathercoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".feathercoin").mkdir(parents=True, exist_ok=True)
    (root / ".feathercoin" / "feathercoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- digibyte: ~/.digibyte/digibyte.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("digibyte.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".digibyte").mkdir(parents=True, exist_ok=True)
    (root / ".digibyte" / "digibyte.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- ravencoin: ~/.raven/raven.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("raven.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".raven").mkdir(parents=True, exist_ok=True)
    (root / ".raven" / "raven.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- monacoin: ~/.monacoin/monacoin.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("monacoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".monacoin").mkdir(parents=True, exist_ok=True)
    (root / ".monacoin" / "monacoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- groestlcoin: ~/.groestlcoin/groestlcoin.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("groestlcoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".groestlcoin").mkdir(parents=True, exist_ok=True)
    (root / ".groestlcoin" / "groestlcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- viacoin: ~/.viacoin/viacoin.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("viacoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".viacoin").mkdir(parents=True, exist_ok=True)
    (root / ".viacoin" / "viacoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- reddcoin: ~/.reddcoin/reddcoin.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("reddcoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".reddcoin").mkdir(parents=True, exist_ok=True)
    (root / ".reddcoin" / "reddcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- pivx: ~/.pivx/pivx.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("pivx.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".pivx").mkdir(parents=True, exist_ok=True)
    (root / ".pivx" / "pivx.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- syscoin: ~/.syscoin/syscoin.conf
    # (Bitcoin Core fork; same rpcpassword line, caught
    # by the existing bitcoin_rpcpassword pattern. The
    # ("syscoin.conf", "bitcoin_rpcpassword") EXPECTED
    # pair is added with this target.)
    (root / ".syscoin").mkdir(parents=True, exist_ok=True)
    (root / ".syscoin" / "syscoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- firo: ~/.firo/firo.conf
    (root / ".firo").mkdir(parents=True, exist_ok=True)
    (root / ".firo" / "firo.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- navcoin: ~/.navcoin4/navcoin.conf
    (root / ".navcoin4").mkdir(parents=True, exist_ok=True)
    (root / ".navcoin4" / "navcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- qtum: ~/.qtum/qtum.conf
    (root / ".qtum").mkdir(parents=True, exist_ok=True)
    (root / ".qtum" / "qtum.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- blackmore: ~/.blackmore/blackmore.conf
    (root / ".blackmore").mkdir(parents=True, exist_ok=True)
    (root / ".blackmore" / "blackmore.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- particl: ~/.particl/particl.conf
    (root / ".particl").mkdir(parents=True, exist_ok=True)
    (root / ".particl" / "particl.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- bitcoingold: ~/.bitcoingold/bitcoingold.conf
    (root / ".bitcoingold").mkdir(parents=True, exist_ok=True)
    (root / ".bitcoingold" / "bitcoingold.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- crown: ~/.crown/crown.conf
    (root / ".crown").mkdir(parents=True, exist_ok=True)
    (root / ".crown" / "crown.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- komodo: ~/.komodo/komodo.conf
    (root / ".komodo").mkdir(parents=True, exist_ok=True)
    (root / ".komodo" / "komodo.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- blocknet: ~/.blocknet/blocknet.conf
    (root / ".blocknet").mkdir(parents=True, exist_ok=True)
    (root / ".blocknet" / "blocknet.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- blackcoin: ~/.blackcoin/blackcoin.conf
    (root / ".blackcoin").mkdir(parents=True, exist_ok=True)
    (root / ".blackcoin" / "blackcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- horizen: ~/.zen/zen.conf
    (root / ".zen").mkdir(parents=True, exist_ok=True)
    (root / ".zen" / "zen.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- terracoin: ~/.terracoincore/terracoin.conf
    (root / ".terracoincore").mkdir(parents=True, exist_ok=True)
    (root / ".terracoincore" / "terracoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- primecoin: ~/.primecoin/primecoin.conf
    (root / ".primecoin").mkdir(parents=True, exist_ok=True)
    (root / ".primecoin" / "primecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- neblio: ~/.neblio/neblio.conf
    (root / ".neblio").mkdir(parents=True, exist_ok=True)
    (root / ".neblio" / "neblio.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- gridcoin: ~/.GridcoinResearch/gridcoinresearch.conf
    (root / ".GridcoinResearch").mkdir(parents=True, exist_ok=True)
    (root / ".GridcoinResearch" / "gridcoinresearch.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- mintcoin: ~/.MintCoin/MintCoin.conf
    (root / ".MintCoin").mkdir(parents=True, exist_ok=True)
    (root / ".MintCoin" / "MintCoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- novacoin: ~/.novacoin/novacoin.conf
    (root / ".novacoin").mkdir(parents=True, exist_ok=True)
    (root / ".novacoin" / "novacoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- potcoin: ~/.PotCoin/PotCoin.conf
    (root / ".PotCoin").mkdir(parents=True, exist_ok=True)
    (root / ".PotCoin" / "PotCoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- emercoin: ~/.emercoin/emercoin.conf
    (root / ".emercoin").mkdir(parents=True, exist_ok=True)
    (root / ".emercoin" / "emercoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- einsteinium: ~/.einsteinium/einsteinium.conf
    (root / ".einsteinium").mkdir(parents=True, exist_ok=True)
    (root / ".einsteinium" / "einsteinium.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- curecoin: ~/.curecoin/curecoin.conf
    (root / ".curecoin").mkdir(parents=True, exist_ok=True)
    (root / ".curecoin" / "curecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- florincoin: ~/.florincoin/florincoin.conf
    (root / ".florincoin").mkdir(parents=True, exist_ok=True)
    (root / ".florincoin" / "florincoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- zetacoin: ~/.zetacoin/zetacoin.conf
    (root / ".zetacoin").mkdir(parents=True, exist_ok=True)
    (root / ".zetacoin" / "zetacoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- auroracoin: ~/.auroracoin/auroracoin.conf
    (root / ".auroracoin").mkdir(parents=True, exist_ok=True)
    (root / ".auroracoin" / "auroracoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- myriadcoin: ~/.myriadcoin/myriadcoin.conf
    (root / ".myriadcoin").mkdir(parents=True, exist_ok=True)
    (root / ".myriadcoin" / "myriadcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- denarius: ~/.denarius/denarius.conf
    (root / ".denarius").mkdir(parents=True, exist_ok=True)
    (root / ".denarius" / "denarius.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- megacoin: ~/.megacoin/megacoin.conf
    (root / ".megacoin").mkdir(parents=True, exist_ok=True)
    (root / ".megacoin" / "megacoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- freicoin: ~/.freicoin/freicoin.conf
    (root / ".freicoin").mkdir(parents=True, exist_ok=True)
    (root / ".freicoin" / "freicoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bitcore: ~/.bitcore/bitcore.conf
    (root / ".bitcore").mkdir(parents=True, exist_ok=True)
    (root / ".bitcore" / "bitcore.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- gamecredits: ~/.gamecredits/gamecredits.conf
    (root / ".gamecredits").mkdir(parents=True, exist_ok=True)
    (root / ".gamecredits" / "gamecredits.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- slimcoin: ~/.slimcoin/slimcoin.conf
    (root / ".slimcoin").mkdir(parents=True, exist_ok=True)
    (root / ".slimcoin" / "slimcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- unobtanium: ~/.unobtanium/unobtanium.conf
    (root / ".unobtanium").mkdir(parents=True, exist_ok=True)
    (root / ".unobtanium" / "unobtanium.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- anoncoin: ~/.anoncoin/anoncoin.conf
    (root / ".anoncoin").mkdir(parents=True, exist_ok=True)
    (root / ".anoncoin" / "anoncoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- smartcash: ~/.smartcash/smartcash.conf
    (root / ".smartcash").mkdir(parents=True, exist_ok=True)
    (root / ".smartcash" / "smartcash.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- garlicoin: ~/.garlicoin/garlicoin.conf
    (root / ".garlicoin").mkdir(parents=True, exist_ok=True)
    (root / ".garlicoin" / "garlicoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- ixcoin: ~/.ixcoin/ixcoin.conf
    (root / ".ixcoin").mkdir(parents=True, exist_ok=True)
    (root / ".ixcoin" / "ixcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- hobonickels: ~/.HoboNickels/HoboNickels.conf
    (root / ".HoboNickels").mkdir(parents=True, exist_ok=True)
    (root / ".HoboNickels" / "HoboNickels.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bottlecaps: ~/.BottleCaps/BottleCaps.conf
    (root / ".BottleCaps").mkdir(parents=True, exist_ok=True)
    (root / ".BottleCaps" / "BottleCaps.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- phoenixcoin: ~/.phoenixcoin/phoenixcoin.conf
    (root / ".phoenixcoin").mkdir(parents=True, exist_ok=True)
    (root / ".phoenixcoin" / "phoenixcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- earthcoin: ~/.earthcoin/earthcoin.conf
    (root / ".earthcoin").mkdir(parents=True, exist_ok=True)
    (root / ".earthcoin" / "earthcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- infinitecoin: ~/.infinitecoin/infinitecoin.conf
    (root / ".infinitecoin").mkdir(parents=True, exist_ok=True)
    (root / ".infinitecoin" / "infinitecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- solarcoin: ~/.solarcoin/solarcoin.conf
    (root / ".solarcoin").mkdir(parents=True, exist_ok=True)
    (root / ".solarcoin" / "solarcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- orbitcoin: ~/.Orbitcoin/Orbitcoin.conf
    (root / ".Orbitcoin").mkdir(parents=True, exist_ok=True)
    (root / ".Orbitcoin" / "Orbitcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- yacoin: ~/.yacoin/yacoin.conf
    (root / ".yacoin").mkdir(parents=True, exist_ok=True)
    (root / ".yacoin" / "yacoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- cloakcoin: ~/.CloakCoin/CloakCoin.conf
    (root / ".CloakCoin").mkdir(parents=True, exist_ok=True)
    (root / ".CloakCoin" / "CloakCoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- trezarcoin: ~/.trezarcoin/trezarcoin.conf
    (root / ".trezarcoin").mkdir(parents=True, exist_ok=True)
    (root / ".trezarcoin" / "trezarcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- gobyte: ~/.gobytecore/gobyte.conf
    (root / ".gobytecore").mkdir(parents=True, exist_ok=True)
    (root / ".gobytecore" / "gobyte.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- maxcoin: ~/.maxcoin/maxcoin.conf
    (root / ".maxcoin").mkdir(parents=True, exist_ok=True)
    (root / ".maxcoin" / "maxcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- riecoin: ~/.riecoin/riecoin.conf
    (root / ".riecoin").mkdir(parents=True, exist_ok=True)
    (root / ".riecoin" / "riecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- luckycoin: ~/.luckycoin/luckycoin.conf
    (root / ".luckycoin").mkdir(parents=True, exist_ok=True)
    (root / ".luckycoin" / "luckycoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- cryptobullion: ~/.CryptoBullion/CryptoBullion.conf
    (root / ".CryptoBullion").mkdir(parents=True, exist_ok=True)
    (root / ".CryptoBullion" / "CryptoBullion.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- dimecoin: ~/.dimecoin/dimecoin.conf
    (root / ".dimecoin").mkdir(parents=True, exist_ok=True)
    (root / ".dimecoin" / "dimecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- digitalcoin: ~/.digitalcoin/digitalcoin.conf
    (root / ".digitalcoin").mkdir(parents=True, exist_ok=True)
    (root / ".digitalcoin" / "digitalcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- sexcoin: ~/.sexcoin/sexcoin.conf
    (root / ".sexcoin").mkdir(parents=True, exist_ok=True)
    (root / ".sexcoin" / "sexcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bbqcoin: ~/.bbqcoin/bbqcoin.conf
    (root / ".bbqcoin").mkdir(parents=True, exist_ok=True)
    (root / ".bbqcoin" / "bbqcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- mazacoin: ~/.mazacoin/mazacoin.conf
    (root / ".mazacoin").mkdir(parents=True, exist_ok=True)
    (root / ".mazacoin" / "mazacoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- 42coin: ~/.42/42.conf
    (root / ".42").mkdir(parents=True, exist_ok=True)
    (root / ".42" / "42.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- chaincoin: ~/.chaincoincore/chaincoin.conf
    (root / ".chaincoincore").mkdir(parents=True, exist_ok=True)
    (root / ".chaincoincore" / "chaincoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- wagerr: ~/.wagerr/wagerr.conf
    (root / ".wagerr").mkdir(parents=True, exist_ok=True)
    (root / ".wagerr" / "wagerr.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- raptoreum: ~/.raptoreumcore/raptoreum.conf
    (root / ".raptoreumcore").mkdir(parents=True, exist_ok=True)
    (root / ".raptoreumcore" / "raptoreum.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- huntercoin: ~/.huntercoin/huntercoin.conf
    (root / ".huntercoin").mkdir(parents=True, exist_ok=True)
    (root / ".huntercoin" / "huntercoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bitzeny: ~/.bitzeny/bitzeny.conf
    (root / ".bitzeny").mkdir(parents=True, exist_ok=True)
    (root / ".bitzeny" / "bitzeny.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- neoscoin: ~/.neoscoin/neoscoin.conf
    (root / ".neoscoin").mkdir(parents=True, exist_ok=True)
    (root / ".neoscoin" / "neoscoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bitcoinz: ~/.bitcoinz/bitcoinz.conf
    (root / ".bitcoinz").mkdir(parents=True, exist_ok=True)
    (root / ".bitcoinz" / "bitcoinz.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- evergreencoin: ~/.evergreencoin/evergreencoin.conf
    (root / ".evergreencoin").mkdir(parents=True, exist_ok=True)
    (root / ".evergreencoin" / "evergreencoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- smileycoin: ~/.smileycoin/smileycoin.conf
    (root / ".smileycoin").mkdir(parents=True, exist_ok=True)
    (root / ".smileycoin" / "smileycoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- kobocoin: ~/.Kobocoin/Kobocoin.conf
    (root / ".Kobocoin").mkdir(parents=True, exist_ok=True)
    (root / ".Kobocoin" / "Kobocoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- zclassic: ~/.zclassic/zclassic.conf
    (root / ".zclassic").mkdir(parents=True, exist_ok=True)
    (root / ".zclassic" / "zclassic.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- zeitcoin: ~/.zeitcoin/zeitcoin.conf
    (root / ".zeitcoin").mkdir(parents=True, exist_ok=True)
    (root / ".zeitcoin" / "zeitcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- stratis: ~/.stratis/stratis.conf
    (root / ".stratis").mkdir(parents=True, exist_ok=True)
    (root / ".stratis" / "stratis.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- koto: ~/.koto/koto.conf
    (root / ".koto").mkdir(parents=True, exist_ok=True)
    (root / ".koto" / "koto.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- fastcoin: ~/.fastcoin/fastcoin.conf
    (root / ".fastcoin").mkdir(parents=True, exist_ok=True)
    (root / ".fastcoin" / "fastcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- nyancoin: ~/.NyanCoin/NyanCoin.conf
    (root / ".NyanCoin").mkdir(parents=True, exist_ok=True)
    (root / ".NyanCoin" / "NyanCoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- dcrd: ~/.dcrd/dcrd.conf
    (root / ".dcrd").mkdir(parents=True, exist_ok=True)
    (root / ".dcrd" / "dcrd.conf").write_text(
        "rpcuser=example\nrpcpass=" + DUMMIES["dcrd_rpcpass"] + "\n",
        encoding="utf-8",
    )

    # --- casinocoin: ~/.casinocoin/casinocoin.conf
    (root / ".casinocoin").mkdir(parents=True, exist_ok=True)
    (root / ".casinocoin" / "casinocoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- electra: ~/.Electra/Electra.conf
    (root / ".Electra").mkdir(parents=True, exist_ok=True)
    (root / ".Electra" / "Electra.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- emark: ~/.eMark-volume-2/eMark.conf
    (root / ".eMark-volume-2").mkdir(parents=True, exist_ok=True)
    (root / ".eMark-volume-2" / "eMark.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- mincoin: ~/.mincoin/mincoin.conf
    (root / ".mincoin").mkdir(parents=True, exist_ok=True)
    (root / ".mincoin" / "mincoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- pesetacoin: ~/.pesetacoin/pesetacoin.conf
    (root / ".pesetacoin").mkdir(parents=True, exist_ok=True)
    (root / ".pesetacoin" / "pesetacoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- straks: ~/.straks/straks.conf
    (root / ".straks").mkdir(parents=True, exist_ok=True)
    (root / ".straks" / "straks.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- neutron: ~/.neutron/neutron.conf
    (root / ".neutron").mkdir(parents=True, exist_ok=True)
    (root / ".neutron" / "neutron.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- vivo: ~/.vivocore/vivo.conf
    (root / ".vivocore").mkdir(parents=True, exist_ok=True)
    (root / ".vivocore" / "vivo.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- gulden: ~/.gulden/gulden.conf
    (root / ".gulden").mkdir(parents=True, exist_ok=True)
    (root / ".gulden" / "gulden.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- litecoincash: ~/.litecoincash/litecoincash.conf
    (root / ".litecoincash").mkdir(parents=True, exist_ok=True)
    (root / ".litecoincash" / "litecoincash.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- shadowcoin: ~/.shadowcoin/shadowcoin.conf
    (root / ".shadowcoin").mkdir(parents=True, exist_ok=True)
    (root / ".shadowcoin" / "shadowcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- worldcoin: ~/.worldcoin/worldcoin.conf
    (root / ".worldcoin").mkdir(parents=True, exist_ok=True)
    (root / ".worldcoin" / "worldcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- skeincoin: ~/.skeincoin/skeincoin.conf
    (root / ".skeincoin").mkdir(parents=True, exist_ok=True)
    (root / ".skeincoin" / "skeincoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- faircoin: ~/.faircoin2/faircoin.conf
    (root / ".faircoin2").mkdir(parents=True, exist_ok=True)
    (root / ".faircoin2" / "faircoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- colossusxt: ~/.ColossusXT/ColossusXT.conf
    (root / ".ColossusXT").mkdir(parents=True, exist_ok=True)
    (root / ".ColossusXT" / "ColossusXT.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- zelcash: ~/.zelcash/zelcash.conf
    (root / ".zelcash").mkdir(parents=True, exist_ok=True)
    (root / ".zelcash" / "zelcash.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bitcoinplus: ~/.bitcoinplus/bitcoinplus.conf
    (root / ".bitcoinplus").mkdir(parents=True, exist_ok=True)
    (root / ".bitcoinplus" / "bitcoinplus.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- biblepay: ~/.biblepay/biblepay.conf
    (root / ".biblepay").mkdir(parents=True, exist_ok=True)
    (root / ".biblepay" / "biblepay.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- vericoin: ~/.vericoin/vericoin.conf
    (root / ".vericoin").mkdir(parents=True, exist_ok=True)
    (root / ".vericoin" / "vericoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- dnotes: ~/.dnotes2/dnotes.conf
    (root / ".dnotes2").mkdir(parents=True, exist_ok=True)
    (root / ".dnotes2" / "dnotes.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- veil: ~/.veil/veil.conf
    # The ("veil.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".veil").mkdir(parents=True, exist_ok=True)
    (root / ".veil" / "veil.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bunnycoin: ~/.bunnycoin/bunnycoin.conf
    # The ("bunnycoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".bunnycoin").mkdir(parents=True, exist_ok=True)
    (root / ".bunnycoin" / "bunnycoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- fluttercoin: ~/.fluttercoin/fluttercoin.conf
    # The ("fluttercoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".fluttercoin").mkdir(parents=True, exist_ok=True)
    (root / ".fluttercoin" / "fluttercoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- franko: ~/.franko/franko.conf
    # The ("franko.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".franko").mkdir(parents=True, exist_ok=True)
    (root / ".franko" / "franko.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- sibcoin: ~/.sibcoin/sibcoin.conf
    # The ("sibcoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".sibcoin").mkdir(parents=True, exist_ok=True)
    (root / ".sibcoin" / "sibcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- hempcoin: ~/.thc/hempcoin.conf
    # The ("hempcoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".thc").mkdir(parents=True, exist_ok=True)
    (root / ".thc" / "hempcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- gentarium: ~/.gentariumcore/gentarium.conf
    # The ("gentarium.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".gentariumcore").mkdir(parents=True, exist_ok=True)
    (root / ".gentariumcore" / "gentarium.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- photoncoin: ~/.photoncoin/photoncoin.conf
    # The ("photoncoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".photoncoin").mkdir(parents=True, exist_ok=True)
    (root / ".photoncoin" / "photoncoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- dopecoin: ~/.DopecoinV3/Dopecoin.conf
    # The ("Dopecoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".DopecoinV3").mkdir(parents=True, exist_ok=True)
    (root / ".DopecoinV3" / "Dopecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- magi: ~/.magi/magi.conf
    # The ("magi.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".magi").mkdir(parents=True, exist_ok=True)
    (root / ".magi" / "magi.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bitmark: ~/.bitmark/bitmark.conf
    # The ("bitmark.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".bitmark").mkdir(parents=True, exist_ok=True)
    (root / ".bitmark" / "bitmark.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- btcprivate: ~/.btcprivate/btcprivate.conf
    # The ("btcprivate.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".btcprivate").mkdir(parents=True, exist_ok=True)
    (root / ".btcprivate" / "btcprivate.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- karmacoin: ~/.karmacoin/karmacoin.conf
    # The ("karmacoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".karmacoin").mkdir(parents=True, exist_ok=True)
    (root / ".karmacoin" / "karmacoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- capricoin: ~/.Capricoin/Capricoin.conf
    # The ("Capricoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".Capricoin").mkdir(parents=True, exist_ok=True)
    (root / ".Capricoin" / "Capricoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- catcoin: ~/.catcoin/catcoin.conf
    # The ("catcoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".catcoin").mkdir(parents=True, exist_ok=True)
    (root / ".catcoin" / "catcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- parkbyte: ~/.ParkByte/parkbyte.conf
    # The ("parkbyte.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".ParkByte").mkdir(parents=True, exist_ok=True)
    (root / ".ParkByte" / "parkbyte.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- clam: ~/.clam/clam.conf
    # The ("clam.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".clam").mkdir(parents=True, exist_ok=True)
    (root / ".clam" / "clam.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- netcoin: ~/.netcoin/netcoin.conf
    # The ("netcoin.conf", "bitcoin_rpcpassword") EXPECTED pair
    # is added with this target.
    (root / ".netcoin").mkdir(parents=True, exist_ok=True)
    (root / ".netcoin" / "netcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bitcoingod: ~/.bitcoingod/bitcoin.conf
    # ("bitcoin.conf", "bitcoin_rpcpassword") EXPECTED pair already exists
    # from the bitcoin target, so no new pair is added with this target.
    (root / ".bitcoingod").mkdir(parents=True, exist_ok=True)
    (root / ".bitcoingod" / "bitcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- innova: ~/.innovacore/innova.conf
    (root / ".innovacore").mkdir(parents=True, exist_ok=True)
    (root / ".innovacore" / "innova.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- sugarchain: ~/.sugarchain/sugarchain.conf
    (root / ".sugarchain").mkdir(parents=True, exist_ok=True)
    (root / ".sugarchain" / "sugarchain.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- truckcoin: ~/.Truckcoin/Truckcoin.conf
    (root / ".Truckcoin").mkdir(parents=True, exist_ok=True)
    (root / ".Truckcoin" / "Truckcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- snowgem: ~/.snowgem/snowgem.conf
    (root / ".snowgem").mkdir(parents=True, exist_ok=True)
    (root / ".snowgem" / "snowgem.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- phore: ~/.phore/phore.conf
    (root / ".phore").mkdir(parents=True, exist_ok=True)
    (root / ".phore" / "phore.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- tagcoin: ~/.TagCoin/TagCoin.conf
    (root / ".TagCoin").mkdir(parents=True, exist_ok=True)
    (root / ".TagCoin" / "TagCoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- whitecoin: ~/.Whitecoin/Whitecoin.conf
    (root / ".Whitecoin").mkdir(parents=True, exist_ok=True)
    (root / ".Whitecoin" / "Whitecoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- spreadcoin: ~/.spreadcoin/spreadcoin.conf
    (root / ".spreadcoin").mkdir(parents=True, exist_ok=True)
    (root / ".spreadcoin" / "spreadcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- bulwark: ~/.bulwark/bulwark.conf
    (root / ".bulwark").mkdir(parents=True, exist_ok=True)
    (root / ".bulwark" / "bulwark.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- okcash: ~/.okcash/okcash.conf
    (root / ".okcash").mkdir(parents=True, exist_ok=True)
    (root / ".okcash" / "okcash.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- quarkcoin: ~/.quarkcoin/quarkcoin.conf
    (root / ".quarkcoin").mkdir(parents=True, exist_ok=True)
    (root / ".quarkcoin" / "quarkcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- pinkcoin: ~/.pinkcoin/pinkcoin.conf
    (root / ".pinkcoin").mkdir(parents=True, exist_ok=True)
    (root / ".pinkcoin" / "pinkcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- argentum: ~/.argentum/argentum.conf
    (root / ".argentum").mkdir(parents=True, exist_ok=True)
    (root / ".argentum" / "argentum.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- mooncoin: ~/.Mooncoin/Mooncoin.conf
    (root / ".Mooncoin").mkdir(parents=True, exist_ok=True)
    (root / ".Mooncoin" / "Mooncoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- rubycoin: ~/.rubycoin/rubycoin.conf
    (root / ".rubycoin").mkdir(parents=True, exist_ok=True)
    (root / ".rubycoin" / "rubycoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- fujicoin: ~/.fujicoin/fujicoin.conf
    (root / ".fujicoin").mkdir(parents=True, exist_ok=True)
    (root / ".fujicoin" / "fujicoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- cannabiscoin: ~/.CannabisCoin/CannabisCoin.conf
    (root / ".CannabisCoin").mkdir(parents=True, exist_ok=True)
    (root / ".CannabisCoin" / "CannabisCoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- htmlcoin: ~/.htmlcoin/htmlcoin.conf
    (root / ".htmlcoin").mkdir(parents=True, exist_ok=True)
    (root / ".htmlcoin" / "htmlcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- goldcoin: ~/.goldcoin/goldcoin.conf
    (root / ".goldcoin").mkdir(parents=True, exist_ok=True)
    (root / ".goldcoin" / "goldcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- devcoin: ~/.devcoin/devcoin.conf
    (root / ".devcoin").mkdir(parents=True, exist_ok=True)
    (root / ".devcoin" / "devcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n",
        encoding="utf-8",
    )

    # --- verge: ~/.VERGE/VERGE.conf
    (root / ".VERGE").mkdir(parents=True, exist_ok=True)
    (root / ".VERGE" / "VERGE.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- bitcoin: ~/.bitcoin/bitcoin.conf
    (root / ".bitcoin").mkdir(parents=True, exist_ok=True)
    (root / ".bitcoin" / "bitcoin.conf").write_text(
        "rpcuser=example\nrpcpassword=" + DUMMIES["bitcoin_rpcpassword"] + "\n"
        "rpcauth=example:salt$hash\n",
        encoding="utf-8",
    )

    # --- borgmatic: current and legacy per-user configuration paths
    for dirname in ("borgmatic", "borgmatic.d"):
        config = root / ".config" / dirname
        config.mkdir(parents=True, exist_ok=True)
        (config / "config.yaml").write_text(
            "storage:\n  encryption_passphrase: " + DUMMIES["borgmatic_passphrase"] + "\n",
            encoding="utf-8",
        )

    # --- Signal Desktop: Linux and macOS config.json files
    for signal_config in (
        root / ".config" / "Signal" / "config.json",
        root / "Library" / "Application Support" / "Signal" / "config.json",
    ):
        signal_config.parent.mkdir(parents=True, exist_ok=True)
        signal_config.write_text(
            '{\n  "key": "' + DUMMIES["signal_db_key"] + '",\n'
            '  "unrelated": "not a database key"\n}\n',
            encoding="utf-8",
        )

    # --- himalaya (himalaya): ~/.config/himalaya/config.toml
    (root / ".config" / "himalaya").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "himalaya" / "config.toml").write_text(
        '[accounts.personal.auth]\n'
        'passwd.raw = "' + DUMMIES["himalaya_raw_password"] + '"\n'
        'passwd.cmd = "secret-tool lookup"\n'
        '# passwd.raw = "commented-out-not-a-secret"\n'
        'note = "passwd.raw = \\"embedded-not-a-secret\\""\n',
        encoding="utf-8",
    )

    # --- aerc (aerc): ~/.config/aerc/accounts.conf
    (root / ".config" / "aerc").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "aerc" / "accounts.conf").write_text(
        "source = imaps://alice:" + DUMMIES["aerc_url_password"] + "@imap.example.com:993\n"
        "outgoing = smtps://alice:" + DUMMIES["aerc_url_password"] + "@smtp.example.com:465\n"
        "source-cred = imaps://alice:" + DUMMIES["aerc_url_password"] + "@imap.example.com:993\n"
        "homepage = https://" + "alice:" + "not-a-password" + "@example.com\n",
        encoding="utf-8",
    )

    # --- komga (komga): ~/.config/Komga/application.yml
    # Per Komga's social-login documentation, the
    # OAuth2 provider Client Secret is stored in
    # application.yml as the plain-text
    # client-secret value; QuickBox places the
    # per-user file under ~/.config/Komga.
    (root / ".config" / "Komga").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Komga" / "application.yml").write_text(
        "spring:\n"
        "  security:\n"
        "    oauth2:\n"
        "      client:\n"
        "        registration:\n"
        "          google:\n"
        "            client-secret: " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- glances (glances): ~/.config/glances/glances.conf
    # Per the Glances configuration documentation,
    # the per-user config file is $XDG_CONFIG_HOME/
    # glances/glances.conf (~/.config/glances/
    # glances.conf). Export sections such as
    # [influxdb] hold the target service password
    # in plain text.
    (root / ".config" / "glances").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "glances" / "glances.conf").write_text(
        "[influxdb]\n"
        "host=localhost\n"
        "port=8086\n"
        "user=root\n"
        "password=" + DUMMIES["generic_assignment"] + "\n"
        "db=glances\n",
        encoding="utf-8",
    )

    # --- notifiarr (notifiarr): ~/.config/Notifiarr/config/notifiarr.conf
    # Per the docs verified 2026-12-12, the per-user
    # QuickBox config file is
    # ~/.config/Notifiarr/config/notifiarr.conf and the
    # notifiarr.com API key is stored as the api_key
    # value in plain text (UUID-shaped token).
    (root / ".config" / "Notifiarr" / "config").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Notifiarr" / "config" / "notifiarr.conf").write_text(
        'api_key = "' + DUMMIES["notifiarr_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- autobrr (autobrr): ~/.config/autobrr/config.toml
    # Per the docs verified 2026-12-12, the per-user
    # config file is ~/.config/autobrr/config.toml
    # and the generated session secret is stored as
    # the sessionSecret value in plain text.
    (root / ".config" / "autobrr").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "autobrr" / "config.toml").write_text(
        'sessionSecret = "' + DUMMIES["autobrr_session_secret"] + '"\n',
        encoding="utf-8",
    )

    # --- nzbhydra (nzbhydra): ~/.config/NZBHydra2/nzbhydra.yml
    # Per the docs verified 2026-12-12, the per-user
    # config file is ~/.config/NZBHydra2/nzbhydra.yml
    # and the instance API key is stored as the
    # apiKey value under the main: section.
    (root / ".config" / "NZBHydra2").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "NZBHydra2" / "nzbhydra.yml").write_text(
        "main:\n  apiKey: " + DUMMIES["nzbhydra_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- navidrome (navidrome): ~/navidrome.toml
    # Per the docs verified 2026-12-12, the config file
    # is navidrome.toml (examples assume it in the home
    # directory) and the Last.fm API secret is stored as
    # the LastFM.Secret option in plain text.
    (root / "navidrome.toml").write_text(
        'MusicFolder = "/music"\n'
        + 'LastFM.ApiKey = "' + "a1" * 16 + '"\n'
        + 'LastFM.Secret = "' + DUMMIES["navidrome_lastfm_secret"] + '"\n',
        encoding="utf-8",
    )

    # --- plex (plex): ~/Library/Application Support/Plex Media Server/Preferences.xml
    # Per the docs verified 2026-12-12, the preferences
    # file is Preferences.xml in the Plex Media Server
    # data directory and the account token is stored as
    # the PlexOnlineToken XML attribute.
    (root / "Library" / "Application Support" / "Plex Media Server").mkdir(parents=True, exist_ok=True)
    (root / "Library" / "Application Support" / "Plex Media Server" / "Preferences.xml").write_text(
        '<Preferences PlexOnlineToken="' + DUMMIES["plex_token"] + '" PlexOnlineUsername="fixture-user"/>\n',
        encoding="utf-8",
    )

    # --- medusa (medusa): ~/.config/Medusa/config.ini
    # Per the docs verified 2026-12-12, the per-user
    # config file is ~/.config/Medusa/config.ini
    # and the API key is stored on an `api_key =` line.
    (root / ".config" / "Medusa").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Medusa" / "config.ini").write_text(
        "[General]\napi_key = " + DUMMIES["medusa_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- sickchill (sickchill): ~/.config/SickChill/config.ini
    # Per the docs verified 2026-12-12, the per-user
    # config file is ~/.config/SickChill/config.ini
    # and the API key is stored on an `api_key =` line.
    (root / ".config" / "SickChill").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "SickChill" / "config.ini").write_text(
        "[General]\napi_key = " + DUMMIES["sickchill_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- headphones (headphones): ~/.config/Headphones/config.ini
    # Per the docs verified 2026-12-12, the Linux
    # config file is ~/.config/Headphones/config.ini
    # and the API key is stored on an `api_key =` line.
    (root / ".config" / "Headphones").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Headphones" / "config.ini").write_text(
        "[General]\napi_key = " + DUMMIES["headphones_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- lazylibrarian (lazylibrarian): ~/.config/LazyLibrarian/config.ini
    # Per the docs verified 2026-12-12, the Linux
    # config file is ~/.config/LazyLibrarian/config.ini
    # and the API key is stored on an `api_key =` line.
    (root / ".config" / "LazyLibrarian").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "LazyLibrarian" / "config.ini").write_text(
        "[General]\napi_key = " + DUMMIES["lazylibrarian_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- prowlarr (prowlarr): ~/.config/Prowlarr/config.xml
    # Per the docs verified 2026-12-12, the Linux
    # config file is ~/.config/Prowlarr/config.xml and
    # the API key is stored in an <ApiKey> element.
    (root / ".config" / "Prowlarr").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Prowlarr" / "config.xml").write_text(
        "<Config>\n<ApiKey>" + DUMMIES["prowlarr_api_key"] + "</ApiKey>\n</Config>\n",
        encoding="utf-8",
    )

    # --- lidarr (lidarr): ~/.config/Lidarr/config.xml
    # Per the docs verified 2026-12-12, the Linux
    # config file is ~/.config/Lidarr/config.xml and
    # the API key is stored in an <ApiKey> element.
    (root / ".config" / "Lidarr").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Lidarr" / "config.xml").write_text(
        "<Config>\n<ApiKey>" + DUMMIES["lidarr_api_key"] + "</ApiKey>\n</Config>\n",
        encoding="utf-8",
    )

    # --- radarr (radarr): ~/.config/Radarr/config.xml
    # Per the guides verified 2026-12-12, the Linux
    # config file is ~/.config/Radarr/config.xml and
    # the API key is stored in an <ApiKey> element.
    (root / ".config" / "Radarr").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Radarr" / "config.xml").write_text(
        "<Config>\n<ApiKey>" + DUMMIES["radarr_api_key"] + "</ApiKey>\n</Config>\n",
        encoding="utf-8",
    )

    # --- sonarr (sonarr): ~/.config/Sonarr/config.xml
    # Per the guides verified 2026-12-12, the Linux
    # config file is ~/.config/Sonarr/config.xml and
    # the API key is stored in an <ApiKey> element.
    (root / ".config" / "Sonarr").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "Sonarr" / "config.xml").write_text(
        "<Config>\n<ApiKey>" + DUMMIES["sonarr_api_key"] + "</ApiKey>\n</Config>\n",
        encoding="utf-8",
    )

    # --- nzbget (nzbget): ~/.nzbget
    # Per NZBGet's sample configuration file, the
    # POSIX config file is put at ~/.nzbget and
    # ControlPassword is stored in plain text.
    (root / ".nzbget").write_text(
        "ControlPassword=" + DUMMIES["nzbget_password"] + "\n",
        encoding="utf-8",
    )

    # --- sabnzbd (sabnzbd): ~/.sabnzbd/sabnzbd.ini
    # Per SABnzbd's official wiki, the API key is
    # stored in sabnzbd.ini under [misc] as
    # `api_key =`, in plain text.
    (root / ".sabnzbd").mkdir(parents=True, exist_ok=True)
    (root / ".sabnzbd" / "sabnzbd.ini").write_text(
        "[misc]\napi_key = " + DUMMIES["sabnzbd_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- deluge (deluge): ~/.config/deluge/auth
    # Per Deluge's official UserGuide/Authentication
    # page, each auth line is a
    # username:password:level tuple in plaintext.
    (root / ".config" / "deluge").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "deluge" / "auth").write_text(
        "localclient:" + DUMMIES["deluge_password"] + ":10\n",
        encoding="utf-8",
    )

    # --- davfs2 (davfs2): ~/.davfs2/secrets
    # Per davfs2.conf(5) and the ArchWiki davfs2 page,
    # each secrets line is URL, username and password
    # separated by whitespace, the password in plain
    # text, in a mode-600 file.
    (root / ".davfs2").mkdir(parents=True, exist_ok=True)
    (root / ".davfs2" / "secrets").write_text(
        "https://webdav.example.invalid/path fixture-user "
        + DUMMIES["davfs2_password"] + "\n",
        encoding="utf-8",
    )

    # --- sitecopy (sitecopy): ~/.sitecopyrc
    # Per the sitecopy(1) man page CONFIGURATION
    # section, each site definition carries indented
    # server/username/password lines, the password in
    # plain text.
    (root / ".sitecopyrc").write_text(
        "site fixture\n"
        "  server ftp.example.invalid\n"
        "  username fixture-user\n"
        "  password " + DUMMIES["sitecopy_password"] + "\n"
        "  local /home/fixture/site/\n"
        "  remote /var/www/fixture/\n",
        encoding="utf-8",
    )

    # --- znc (znc): ~/.znc/configs/znc.conf
    # Per the znc(1) man page FILES section and the ZNC
    # configuration documentation, each user carries a
    # <Pass password> block with Method/Hash/Salt lines.
    znc_dir = root / ".znc" / "configs"
    znc_dir.mkdir(parents=True, exist_ok=True)
    (znc_dir / "znc.conf").write_text(
        "Version = 1.9.0\n"
        "<User fixture>\n"
        "    <Pass password>\n"
        "        Method = sha256\n"
        "        Hash = " + DUMMIES["znc_password_hash"] + "\n"
        "        Salt = FixtureSalt0123456\n"
        "    </Pass>\n"
        "</User>\n",
        encoding="utf-8",
    )

    # --- psi (psi): ~/.config/psi/profiles/default/accounts.xml
    # Per Psi's encodePassword(), the <password> element
    # holds each password character XORed with a key
    # character and printed as a 4-digit hex number.
    psi_dir = root / ".config" / "psi" / "profiles" / "default"
    psi_dir.mkdir(parents=True, exist_ok=True)
    (psi_dir / "accounts.xml").write_text(
        "<accounts>\n"
        "<account>\n"
        "<password>" + DUMMIES["psi_password"] + "</password>\n"
        "</account>\n"
        "</accounts>\n",
        encoding="utf-8",
    )

    # --- profanity (profanity): ~/.local/share/profanity/accounts
    # Per the profanity-account(1) man page, a set
    # account password is stored in plaintext in the
    # GKeyFile-style accounts file.
    profanity_dir = root / ".local" / "share" / "profanity"
    profanity_dir.mkdir(parents=True, exist_ok=True)
    (profanity_dir / "accounts").write_text(
        "[fixture]\n"
        "jid=fixture@example.com\n"
        "password=" + DUMMIES["profanity_password"] + "\n",
        encoding="utf-8",
    )

    # --- mcabber (mcabber): ~/.mcabber/mcabberrc
    # Per the mcabber(1) man page and the sample
    # mcabberrc, the default configuration file holds
    # the Jabber password in plaintext as
    # `set password = ...`.
    mcabber_dir = root / ".mcabber"
    mcabber_dir.mkdir(parents=True, exist_ok=True)
    (mcabber_dir / "mcabberrc").write_text(
        "set jid = fixture@example.com\n"
        "set password = " + DUMMIES["mcabber_password"] + "\n",
        encoding="utf-8",
    )

    # --- sbt (sbt): ~/.sbt/.credentials
    # Per the sbt Reference Manual, the credentials file is a
    # properties file with realm / host / user / password keys,
    # conventionally at ~/.sbt/.credentials.
    sbt_dir = root / ".sbt"
    sbt_dir.mkdir(parents=True, exist_ok=True)
    (sbt_dir / ".credentials").write_text(
        "realm=Sonatype Nexus Repository Manager\n"
        "host=my.artifact.repo.net\n"
        "user=admin\n"
        "password=" + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Ivy credentials (ivy-credentials): ~/.ivy2/.credentials
    # Per the sbt Reference Manual (Publishing / Proxy
    # Repositories), the credentials file is a properties
    # file with realm / host / user / password keys at
    # ~/.ivy2/.credentials (distinct from ~/.sbt/.credentials).
    ivy_dir = root / ".ivy2"
    ivy_dir.mkdir(parents=True, exist_ok=True)
    (ivy_dir / ".credentials").write_text(
        "realm=Sonatype Nexus Repository Manager\n"
        "host=nexus.acme.internal\n"
        "user=jane.doe\n"
        "password=" + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Cloud Foundry cf CLI (cloudfoundry): ~/.cf/config.json
    # After `cf login`, the CLI saves config.json with the
    # JWT access token (AccessToken, "bearer ...") and the
    # opaque refresh token (RefreshToken) in plaintext.
    cf_dir = root / ".cf"
    cf_dir.mkdir(parents=True, exist_ok=True)
    (cf_dir / "config.json").write_text(
        "{\n"
        '  "AccessToken": "bearer ' + DUMMIES["jwt_token"] + '",\n'
        '  "RefreshToken": "' + DUMMIES["cloudfoundry_refresh_token"] + '",\n'
        '  "Target": "https://api.cf.example.com"\n'
        "}\n",
        encoding="utf-8",
    )

    # --- Pachyderm pachctl (pachyderm): ~/.pachyderm/config.json
    # pachctl stores its config as JSON; each context's
    # session_token is the secret session token in plaintext.
    pach_dir = root / ".pachyderm"
    pach_dir.mkdir(parents=True, exist_ok=True)
    (pach_dir / "config.json").write_text(
        "{\n"
        '  "v2": {\n'
        '    "active_context": "default",\n'
        '    "contexts": {\n'
        '      "default": {\n'
        '        "pachd_address": "grpc://localhost:30650",\n'
        '        "session_token": "' + DUMMIES["pachyderm_session_token"] + '"\n'
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # --- New Relic CLI (newrelic): ~/.newrelic/newrelic-cli.json
    # `newrelic profiles add` stores each profile's user API
    # key in plaintext under the profile's "apiKey" field.
    nr_dir = root / ".newrelic"
    nr_dir.mkdir(parents=True, exist_ok=True)
    (nr_dir / "newrelic-cli.json").write_text(
        "{\n"
        '  "defaultProfile": "default",\n'
        '  "profiles": {\n'
        '    "default": {\n'
        '      "apiKey": "' + DUMMIES["newrelic_api_key"] + '",\n'
        '      "region": "us",\n'
        '      "accountId": "1234567"\n'
        "    }\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # --- GitLab Runner (gitlab-runner): ~/.gitlab-runner/config.toml
    # Registration writes each runner's authentication token
    # (glrt- prefix) in plaintext under [[runners]] token.
    gr_dir = root / ".gitlab-runner"
    gr_dir.mkdir(parents=True, exist_ok=True)
    (gr_dir / "config.toml").write_text(
        "concurrent = 1\n"
        "[[runners]]\n"
        '  name = "fixture-runner"\n'
        '  url = "https://gitlab.example.com"\n'
        '  token = "' + DUMMIES["gitlab_runner_token"] + '"\n'
        '  executor = "shell"\n',
        encoding="utf-8",
    )

    # --- Slack CLI (slack-cli): ~/.slack/credentials.json
    # `slack auth login` saves the authorization data there;
    # the workspace token is a Slack configuration token
    # (xoxe.xoxp- form) in plaintext JSON.
    sl_dir = root / ".slack"
    sl_dir.mkdir(parents=True, exist_ok=True)
    (sl_dir / "credentials.json").write_text(
        "{\n"
        '  "fixture.slack.com": {\n'
        '    "token": "' + DUMMIES["slack_configuration_access_token"] + '",\n'
        '    "team_id": "T0123456789",\n'
        '    "user_id": "U0123456789"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # --- LaunchDarkly CLI (ldcli): ~/.config/ldcli/config.yml
    # `ldcli config --set access-token ...` saves the account
    # access token there in plaintext YAML.
    ld_dir = root / ".config" / "ldcli"
    ld_dir.mkdir(parents=True, exist_ok=True)
    (ld_dir / "config.yml").write_text(
        "access-token: " + DUMMIES["launchdarkly_access_token"] + "\n"
        "base-uri: https://app.launchdarkly.com\n",
        encoding="utf-8",
    )

    # --- Xata CLI (xata): ~/.config/xata/credentials
    # `xata auth login` saves the API key there in plaintext.
    xata_dir = root / ".config" / "xata"
    xata_dir.mkdir(parents=True, exist_ok=True)
    (xata_dir / "credentials").write_text(
        "{\n"
        '  "default": {\n'
        '    "apiKey": "' + DUMMIES["xata_api_key"] + '"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # --- HubSpot CLI (hubspot): ~/.hscli/config.yml
    # `hs account auth` saves the personal access key there
    # in plaintext under personalAccessKey.
    hscli_dir = root / ".hscli"
    hscli_dir.mkdir(parents=True, exist_ok=True)
    (hscli_dir / "config.yml").write_text(
        "accounts:\n"
        "  - name: DEV\n"
        "    portalId: 1234567\n"
        "    authType: personalaccesskey\n"
        '    personalAccessKey: ' + DUMMIES["hubspot_personal_access_key"] + "\n",
        encoding="utf-8",
    )

    # --- Cassandra cqlsh (cassandra): ~/.cassandra/cqlshrc
    # Per the DataStax cqlshrc docs, the INI config holds the
    # login password in plaintext under [authentication].
    cassandra_dir = root / ".cassandra"
    cassandra_dir.mkdir(parents=True, exist_ok=True)
    (cassandra_dir / "cqlshrc").write_text(
        "[connection]\n"
        "hostname = 127.0.0.1\n"
        "port = 9042\n"
        "[authentication]\n"
        "username = cassandra\n"
        "password = " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- ClickHouse client (clickhouse): ~/.clickhouse-client/config.xml
    # Per the official ClickHouse client docs, the XML config
    # holds the login password in plaintext in a <password>
    # element.
    clickhouse_dir = root / ".clickhouse-client"
    clickhouse_dir.mkdir(parents=True, exist_ok=True)
    (clickhouse_dir / "config.xml").write_text(
        "<config>\n"
        "    <user>default</user>\n"
        "    <password>" + DUMMIES["generic_assignment"] + "</password>\n"
        "</config>\n",
        encoding="utf-8",
    )

    # --- SOPS age keys (sops): ~/.config/sops/age/keys.txt
    # Per the SOPS age docs, the default keys.txt holds each
    # age private key in plaintext as an AGE-SECRET-KEY-1 line,
    # with the public key only in a comment line (not matched).
    sops_dir = root / ".config" / "sops" / "age"
    sops_dir.mkdir(parents=True, exist_ok=True)
    (sops_dir / "keys.txt").write_text(
        "# created: 2026-01-01T00:00:00Z\n"
        "# public key: age1qqqqqqqqqq\n"
        + DUMMIES["age_secret_key"] + "\n",
        encoding="utf-8",
    )

    # --- Concourse fly CLI (concourse): ~/.flyrc
    # `fly login` saves each target's Bearer token in
    # plaintext YAML under targets -> <name> -> token
    # -> value.
    (root / ".flyrc").write_text(
        "targets:\n"
        "  main:\n"
        "    api: https://ci.example.com\n"
        "    team: main\n"
        "    token:\n"
        "      type: Bearer\n"
        "      value: " + DUMMIES["jwt_token"] + "\n",
        encoding="utf-8",
    )

    # --- Travis CI CLI (travis-ci): ~/.travis/config.yml
    # `travis login` stores each endpoint's access token
    # in plaintext YAML under endpoints -> endpoint URL.
    travis_dir = root / ".travis"
    travis_dir.mkdir(parents=True, exist_ok=True)
    (travis_dir / "config.yml").write_text(
        "endpoints:\n"
        "  https://api.travis-ci.com/:\n"
        "    access_token: " + DUMMIES["travis_config_access_token"] + "\n",
        encoding="utf-8",
    )

    # --- Buildkite CLI (buildkite): ~/.config/bk.yaml
    # The legacy `bk configure` flow stored each
    # organization's API token in plaintext YAML under
    # organizations.<slug>.api_token.
    bk_config_dir = root / ".config"
    bk_config_dir.mkdir(parents=True, exist_ok=True)
    (bk_config_dir / "bk.yaml").write_text(
        "organizations:\n"
        "  example-org:\n"
        "    api_token: " + DUMMIES["buildkite_api_token"] + "\n",
        encoding="utf-8",
    )

    # --- Gitea tea CLI (tea): ~/.config/tea/config.yml
    # `tea login add` stores the login access token in
    # plaintext YAML under the `token` key of each login.
    tea_dir = root / ".config" / "tea"
    tea_dir.mkdir(parents=True, exist_ok=True)
    (tea_dir / "config.yml").write_text(
        "logins:\n"
        "  - name: example\n"
        "    url: https://gitea.example.com\n"
        "    token: " + DUMMIES["gitea_tea_token"] + "\n"
        "    default: true\n",
        encoding="utf-8",
    )

    # --- HashiCorp Vault CLI (vault): ~/.vault-token
    # The default token helper writes the token returned by
    # `vault login` as raw plaintext into ~/.vault-token.
    (root / ".vault-token").write_text(
        DUMMIES["hashicorp_vault_token"] + "\n"
        + DUMMIES["openbao_token"] + "\n",
        encoding="utf-8",
    )

    # --- Oracle Cloud Infrastructure CLI (oci): ~/.oci/oci_api_key.pem
    # oci setup config writes the API signing private key in
    # PEM format next to ~/.oci/config, whose key_file entry
    # points at it.
    (root / ".oci").mkdir(parents=True, exist_ok=True)
    (root / ".oci" / "config").write_text(
        "[DEFAULT]\n"
        "user=ocid1.user.oc1..fixture\n"
        "fingerprint=00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff\n"
        "key_file=~/.oci/oci_api_key.pem\n"
        "tenancy=ocid1.tenancy.oc1..fixture\n"
        "region=us-ashburn-1\n",
        encoding="utf-8",
    )
    (root / ".oci" / "oci_api_key.pem").write_text(
        DUMMIES["private_key_block"] + "\n"
        "fixture-key-body\n"
        "-----END OPENSSH PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    # --- Scaleway CLI (scw): ~/.config/scw/config.yaml
    # The shared Scaleway config file saves the API
    # secret_key in plaintext YAML.
    (root / ".config" / "scw").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "scw" / "config.yaml").write_text(
        "access_key: SCWXXXXXXXXXXXXXXXXX\n"
        "secret_key: " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- AWS CLI: ~/.aws/credentials
    # The AWS CLI stores long-lived aws_access_key_id /
    # aws_secret_access_key pairs in plaintext INI.
    (root / ".aws").mkdir(parents=True, exist_ok=True)
    (root / ".aws" / "credentials").write_text(
        "[default]\n"
        "aws_access_key_id = " + DUMMIES["aws_access_key_id"] + "\n"
        "aws_secret_access_key = " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Kubernetes kubeconfig: ~/.kube/config
    # kubectl's default kubeconfig; its users: entries keep
    # bearer tokens / basic-auth passwords in plaintext YAML.
    (root / ".kube").mkdir(parents=True, exist_ok=True)
    (root / ".kube" / "config").write_text(
        "apiVersion: v1\nkind: Config\ncurrent-context: fixture\n"
        "clusters:\n- name: fixture-cluster\n  cluster:\n"
        "    server: https://fixture.invalid:6443\n"
        "users:\n- name: fixture-user\n  user:\n"
        "    token: " + DUMMIES["generic_assignment"] + "\n",
        encoding="utf-8",
    )

    # --- Yandex Cloud CLI (yc): ~/.config/yandex-cloud/config.yaml
    # Profiles saved by `yc config set token ...` / `yc init`
    # keep the OAuth token in this plaintext YAML config.
    (root / ".config" / "yandex-cloud").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "yandex-cloud" / "config.yaml").write_text(
        "current: default\nprofiles:\n  default:\n"
        "    token: " + DUMMIES["generic_assignment"] + "\n"
        "    cloud-id: fixture-cloud\n",
        encoding="utf-8",
    )

    # --- Hetzner Cloud hcloud CLI: ~/.config/hcloud/cli.toml
    # Contexts in cli.toml always store their API token in
    # plaintext, per the hcloud configuration reference.
    (root / ".config/hcloud").mkdir(parents=True, exist_ok=True)
    (root / ".config/hcloud/cli.toml").write_text(
        'active_context = "prod"\n\n[contexts.prod]\nname = "prod"\ntoken = "'
        + DUMMIES["generic_assignment"] + '"\n',
        encoding="utf-8",
    )

    # --- Neon CLI: ~/.config/neon/credentials.json (+ legacy neonctl)
    # `neon login` saves credentials to credentials.json under
    # ~/.config/neon (legacy: ~/.config/neonctl), per Neon docs.
    for _neon_dir in (".config/neon", ".config/neonctl"):
        (root / _neon_dir).mkdir(parents=True, exist_ok=True)
        (root / _neon_dir / "credentials.json").write_text(
            '{\n  "access_token": "' + DUMMIES["neon_api_key"] + '"\n}\n',
            encoding="utf-8",
        )

    # --- Pulumi CLI: ~/.pulumi/credentials.json
    # After `pulumi login`, credentials are recorded in this
    # JSON file (accessTokens map), per Pulumi's own docs.
    (root / ".pulumi").mkdir(parents=True, exist_ok=True)
    (root / ".pulumi" / "credentials.json").write_text(
        '{\n'
        '  "current": "https://api.pulumi.com",\n'
        '  "accessTokens": {\n'
        '    "https://api.pulumi.com": "' + DUMMIES["pulumi_access_token"] + '"\n'
        '  },\n'
        '  "accounts": {\n'
        '    "https://api.pulumi.com": {\n'
        '      "accessToken": "' + DUMMIES["pulumi_access_token"] + '",\n'
        '      "username": "fixture-user"\n'
        '    }\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )

    # --- doctl (DigitalOcean CLI): ~/.config/doctl/config.yaml
    # `doctl auth init` stores the API access token in
    # plaintext in this YAML config (access-token entry),
    # per DigitalOcean's own doctl documentation.
    (root / ".config" / "doctl").mkdir(parents=True, exist_ok=True)
    (root / ".config" / "doctl" / "config.yaml").write_text(
        "access-token: " + DUMMIES["digitalocean_token"] + "\n"
        "output: text\n",
        encoding="utf-8",
    )

    # --- Terraform CLI: ~/.terraform.d/credentials.tfrc.json
    # `terraform login` saves the API token in plaintext in
    # this JSON file (credentials.<host>.token), per
    # HashiCorp's own login documentation.
    (root / ".terraform.d").mkdir(parents=True, exist_ok=True)
    (root / ".terraform.d" / "credentials.tfrc.json").write_text(
        '{\n'
        '  "credentials": {\n'
        '    "app.terraform.io": {\n'
        '      "token": "' + DUMMIES["openai_api_key"] + '"\n'
        '    }\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )

    # --- Terraform CLI config file: ~/.terraformrc
    # HashiCorp's CLI Configuration docs state Terraform
    # expects API tokens in `credentials` blocks in CLI
    # configuration files; ~/.terraformrc is the
    # home-directory location on non-Windows systems.
    (root / ".terraformrc").write_text(
        'credentials "app.terraform.io" {\n'
        '  token = "' + DUMMIES["hashicorp_tf_api_token"] + '"\n'
        '}\n',
        encoding="utf-8",
    )

    # --- MLflow: ~/.mlflow/credentials (INI, [mlflow] section)
    # MLflow reads mlflow_tracking_password from this file;
    # its own docs state the password is stored unencrypted.
    (root / ".mlflow").mkdir(parents=True, exist_ok=True)
    (root / ".mlflow" / "credentials").write_text(
        "[mlflow]\n"
        "mlflow_tracking_username = fixture-user\n"
        "mlflow_tracking_password = " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- Comet ML: ~/.comet.config (home root file)
    # `comet login` saves the API key in plaintext under the
    # [comet] section of ~/.comet.config, a loose home-root
    # file no existing target reached.
    (root / ".comet.config").write_text(
        "[comet]\n"
        "api_key=" + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- ClearML: ~/clearml.conf (home root file)
    # ClearML keeps its api.credentials access_key / secret_key
    # in plaintext HOCON in ~/clearml.conf, a loose home-root
    # file no existing target reached.
    (root / "clearml.conf").write_text(
        "api {\n"
        "  credentials {\n"
        '    "access_key": "' + DUMMIES["groq_api_key"] + '",\n'
        '    "secret_key": "' + DUMMIES["openai_api_key"] + '"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    # --- Modal: ~/.modal.toml (home root file) --------------------------------
    # The Modal CLI stores the workspace token ID (ak-...) and token
    # secret (as-...) in plaintext in ~/.modal.toml, a loose home-root
    # file no existing target reached.
    (root / ".modal.toml").write_text(
        "[fixture]\n"
        f'token_id = "{DUMMIES['modal_token_id']}"\n'
        f'token_secret = "{DUMMIES['modal_token_secret']}"\n'
        "active = true\n",
        encoding="utf-8",
    )

    # --- OpenCommit: ~/.opencommit (home root file) ---------------------------
    # OpenCommit (oco) stores the provider API key in plaintext in
    # ~/.opencommit, a loose suffix-less home-root file no existing
    # target reached.
    (root / ".opencommit").write_text(
        "OCO_AI_PROVIDER=openai\n"
        f"OCO_API_KEY={DUMMIES['openai_api_key']}\n",
        encoding="utf-8",
    )

    # --- aicommits: ~/.aicommits (home root file) ------------------------------
    # aicommits stores the provider API key in plaintext in
    # ~/.aicommits, a loose suffix-less home-root file no existing
    # target reached.
    (root / ".aicommits").write_text(
        "provider=openai\n"
        f"OPENAI_API_KEY={DUMMIES['openai_api_key']}\n",
        encoding="utf-8",
    )

    # --- aicommit2: ~/.aicommit2 + ~/.config/aicommit2/config.ini + logs ------
    # aicommit2 stores provider API keys in plaintext in an INI
    # config file (legacy ~/.aicommit2 in the home root, or the
    # XDG ~/.config/aicommit2/config.ini) and writes log files
    # under ~/.aicommit2_log. No existing target reached them.
    (root / ".aicommit2").write_text(
        "[OPENAI]\n"
        f"key = \"{DUMMIES['openai_api_key']}\"\n",
        encoding="utf-8",
    )
    aicommit2_cfg_dir = root / ".config" / "aicommit2"
    aicommit2_cfg_dir.mkdir(parents=True)
    (aicommit2_cfg_dir / "config.ini").write_text(
        "[ANTHROPIC]\n"
        f"key = \"{DUMMIES['anthropic_api_key']}\"\n",
        encoding="utf-8",
    )
    aicommit2_log_dir = root / ".aicommit2_log"
    aicommit2_log_dir.mkdir(parents=True)
    (aicommit2_log_dir / "aicommit2.log").write_text(
        f"config: api_key = \"{DUMMIES['generic_assignment']}\"\n",
        encoding="utf-8",
    )

    # --- howtfdoi: ~/.config/howtfdoi + ~/.local/state/howtfdoi ------------
    # howtfdoi saves provider API keys in plaintext in
    # ~/.config/howtfdoi/howtfdoi.yaml (first-run setup wizard)
    # and keeps query history under ~/.local/state/howtfdoi.
    # No existing target reached them.
    howtfdoi_cfg_dir = root / ".config" / "howtfdoi"
    howtfdoi_cfg_dir.mkdir(parents=True)
    (howtfdoi_cfg_dir / "howtfdoi.yaml").write_text(
        "provider: anthropic\n"
        f"anthropic_api_key: \"{DUMMIES['anthropic_api_key']}\"\n",
        encoding="utf-8",
    )
    (howtfdoi_cfg_dir / "howtfdoi-config-fixture.json").write_text(
        f"{{\"api_key\": \"{DUMMIES['github_token_classic']}\"}}\n",
        encoding="utf-8",
    )
    howtfdoi_state_dir = root / ".local" / "state" / "howtfdoi"
    howtfdoi_state_dir.mkdir(parents=True)
    (howtfdoi_state_dir / "howtfdoi-history-fixture.jsonl").write_text(
        f"{{\"query\": \"token was {DUMMIES['slack_token']}\"}}\n",
        encoding="utf-8",
    )

    # --- Claude Code Router: ~/.claude-code-router -------------------------
    # Claude Code Router stores provider api_key values in plaintext in
    # ~/.claude-code-router/config.json and writes server request logs
    # under ~/.claude-code-router/logs. No existing target reached them.
    ccrouter_dir = root / ".claude-code-router"
    ccrouter_dir.mkdir(parents=True)
    (ccrouter_dir / "config.json").write_text(
        f"{{\"Providers\": [{{\"name\": \"fixture\", \"api_key\": \"{DUMMIES['openrouter_api_key']}\"}}]}}\n",
        encoding="utf-8",
    )
    (ccrouter_dir / "claude-code-router.log").write_text(
        f"request header: Authorization: Bearer {DUMMIES['bearer_token']}\n",
        encoding="utf-8",
    )
    ccrouter_logs_dir = ccrouter_dir / "logs"
    ccrouter_logs_dir.mkdir(parents=True)
    (ccrouter_logs_dir / "ccr-fixture.log").write_text(
        f"api_key = \"{DUMMIES['generic_assignment']}\"\n",
        encoding="utf-8",
    )

    # --- Shell-AI: ~/.config/shell-ai --------------------------------------
    # Shell-AI (shai) stores provider keys in plaintext in
    # ~/.config/shell-ai/config.json (OPENAI_API_KEY / GROQ_API_KEY);
    # the current rewrite's config.toml in the same folder holds
    # per-provider api_key entries. No existing target reached them.
    shellai_dir = root / ".config" / "shell-ai"
    shellai_dir.mkdir(parents=True)
    (shellai_dir / "config.json").write_text(
        f"{{\"OPENAI_API_KEY\": \"{DUMMIES['openai_api_key']}\", \"GROQ_API_KEY\": \"{DUMMIES['groq_api_key']}\"}}\n",
        encoding="utf-8",
    )
    (shellai_dir / "config.toml").write_text(
        f"api_key = \"{DUMMIES['perplexity_api_key']}\"\n",
        encoding="utf-8",
    )

    # --- AI Shell (Builder.io): ~/.ai-shell --------------------------------
    # AI Shell (@builder.io/ai-shell, the `ai` CLI) stores the OpenAI
    # key in plaintext in ~/.ai-shell, written by
    # `ai config set OPENAI_KEY=...`. No existing target reached it.
    # This is a different product from Shell-AI above.
    (root / ".ai-shell").write_text(
        f"OPENAI_KEY={DUMMIES['openai_api_key']}\n",
        encoding="utf-8",
    )

    # --- Hugging Face: ~/.cache/huggingface/token + stored_tokens ------------
    # The Hugging Face hub library / CLI stores the active access token
    # in plaintext in the token file, and named tokens in stored_tokens
    # beside it. No existing target reached either file.
    hf_dir = root / ".cache" / "huggingface"
    hf_dir.mkdir(parents=True)
    (hf_dir / "token").write_text(
        DUMMIES["huggingface_token"] + "\n",
        encoding="utf-8",
    )
    (hf_dir / "stored_tokens").write_text(
        "[fixture]\ntoken = " + DUMMIES["huggingface_token"] + "\n",
        encoding="utf-8",
    )

    # --- Muse CLI: ~/.copilot -------------------------------------
    # Copilot CLI keeps config / MCP config / the SQLite session store
    # at the top level of ~/.copilot, session event logs under
    # session-state/ and process logs under logs/. No existing target
    # reached any of them.
    copilot_dir = root / ".copilot"
    (copilot_dir / "session-state" / "fixture-session").mkdir(parents=True)
    (copilot_dir / "logs").mkdir(parents=True)
    (copilot_dir / "mcp-config.json").write_text(
        json.dumps({"mcpServers": {"fixture": {"env": {"api_key": DUMMIES["generic_assignment"]}}}}),
        encoding="utf-8",
    )
    (copilot_dir / "session-store.db").write_bytes(
        b"SQLite format 3\x00" + DUMMIES["github_token_classic"].encode() + b"\x00"
    )
    (copilot_dir / "session-state" / "fixture-session" / "events.jsonl").write_text(
        _jsonl_line(f"copilot session key {DUMMIES['anthropic_api_key']} pasted"),
        encoding="utf-8",
    )
    (copilot_dir / "logs" / "copilot-process-fixture.log").write_text(
        f"provider call: Authorization: Bearer {DUMMIES['bearer_token']}\n",
        encoding="utf-8",
    )

    # --- Kiro CLI: ~/.kiro ---------------------------------------------------
    # Kiro CLI keeps session records under ~/.kiro/sessions/cli and
    # global settings (including the MCP config) under
    # ~/.kiro/settings. No existing target reached any of them.
    kiro_dir = root / ".kiro"
    (kiro_dir / "sessions" / "cli").mkdir(parents=True)
    (kiro_dir / "settings").mkdir(parents=True)
    (kiro_dir / "sessions" / "cli" / "kiro-session-fixture.jsonl").write_text(
        _jsonl_line(f"kiro session key {DUMMIES['anthropic_api_key']} pasted"),
        encoding="utf-8",
    )
    (kiro_dir / "settings" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"fixture": {"env": {"api_key": DUMMIES["generic_assignment"]}}}}),
        encoding="utf-8",
    )

    # --- Windsurf: ~/.codeium/windsurf --------------------------------------
    # Windsurf keeps Cascade conversation history under cascade/ (.pb),
    # memories under memories/, and the MCP config at the top level.
    ws_dir = root / ".codeium" / "windsurf"
    (ws_dir / "cascade").mkdir(parents=True)
    (ws_dir / "memories").mkdir(parents=True)
    (ws_dir / "cascade" / "windsurf-cascade-fixture.pb").write_bytes(
        b"cascade session key " + DUMMIES["anthropic_api_key"].encode() + b" pasted"
    )
    (ws_dir / "memories" / "windsurf-memory-fixture.md").write_text(
        f"# memory\n\nmy token is {DUMMIES['github_token_classic']}\n",
        encoding="utf-8",
    )
    (ws_dir / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"fixture": {"env": {"api_key": DUMMIES["generic_assignment"]}}}}),
        encoding="utf-8",
    )

    # --- Goose: ~/.config/goose + ~/.local/share/goose ----------------------
    # Goose keeps its global config (config.yaml, plus the plaintext
    # secrets.yaml fallback) under ~/.config/goose and its session
    # database and logs under ~/.local/share/goose.
    goose_config = root / ".config" / "goose"
    goose_config.mkdir(parents=True)
    (goose_config / "config.yaml").write_text(
        json.dumps({"extensions": {"fixture": {"env": {"api_key": DUMMIES["generic_assignment"]}}}}),
        encoding="utf-8",
    )
    (goose_config / "secrets.yaml").write_text(
        f"ANTHROPIC_API_KEY: {DUMMIES['anthropic_api_key']}\n",
        encoding="utf-8",
    )
    goose_data = root / ".local" / "share" / "goose" 
    (goose_data / "sessions").mkdir(parents=True)
    (goose_data / "logs").mkdir(parents=True)
    (goose_data / "sessions" / "sessions.db").write_bytes(
        b"goose session key " + DUMMIES["github_token_classic"].encode() + b" pasted"
    )
    (goose_data / "logs" / "goose-fixture.log").write_text(
        f"provider call: Authorization: Bearer {DUMMIES['bearer_token']}\n",
        encoding="utf-8",
    )

    # --- Amp: ~/.config/amp + ~/.local/share/amp ----------------------------
    # Amp keeps user settings (settings.jsonc, with amp.mcpServers env
    # blocks) under ~/.config/amp, the plaintext saved sign-in in
    # ~/.local/share/amp/secrets.json, and thread records under
    # ~/.local/share/amp/threads/.
    amp_config = root / ".config" / "amp"
    amp_config.mkdir(parents=True)
    (amp_config / "settings.jsonc").write_text(
        json.dumps({"amp.mcpServers": {"fixture": {"env": {"api_key": DUMMIES["generic_assignment"]}}}}),
        encoding="utf-8",
    )
    amp_data = root / ".local" / "share" / "amp"
    (amp_data / "threads").mkdir(parents=True)
    (amp_data / "secrets.json").write_text(
        json.dumps({"apiKey": DUMMIES["anthropic_api_key"]}),
        encoding="utf-8",
    )
    (amp_data / "threads" / "amp-thread-fixture.jsonl").write_text(
        _jsonl_line(f"amp thread key {DUMMIES['github_token_classic']} pasted"),
        encoding="utf-8",
    )

    # --- Qwen Code: ~/.qwen -------------------------------------------------
    # Qwen Code keeps user settings (settings.json, with env / mcpServers
    # entries), the OAuth sign-in (oauth_creds.json) and an API-key .env
    # under ~/.qwen, and per-project session records under projects/.
    qwen = root / ".qwen"
    (qwen / "projects" / "fixture-project" / "chats").mkdir(parents=True)
    (qwen / "settings.json").write_text(
        json.dumps({"env": {"api_key": DUMMIES["generic_assignment"]}}),
        encoding="utf-8",
    )
    (qwen / "oauth_creds.json").write_text(
        json.dumps({"access_token": DUMMIES["anthropic_api_key"]}),
        encoding="utf-8",
    )
    (qwen / ".env").write_text(
        f"OPENAI_API_KEY={DUMMIES['openai_api_key']}\n",
        encoding="utf-8",
    )
    (qwen / "projects" / "fixture-project" / "chats" / "qwen-session-fixture.jsonl").write_text(
        _jsonl_line(f"qwen session key {DUMMIES['github_token_classic']} pasted"),
        encoding="utf-8",
    )

    # --- Crush: ~/.config/crush + ~/.local/share/crush ----------------------
    # Crush keeps its global config (crushrc / crush.json, whose provider
    # entries can carry API keys) under ~/.config/crush, and the saved
    # sign-in tokens in ~/.local/share/crush/crush.json.
    crush_config = root / ".config" / "crush"
    crush_config.mkdir(parents=True)
    (crush_config / "crush.json").write_text(
        json.dumps({"providers": {"api_key": DUMMIES["generic_assignment"]}}),
        encoding="utf-8",
    )
    (crush_config / "crushrc").write_text(
        f"provider add fixture {DUMMIES['anthropic_api_key']}\n",
        encoding="utf-8",
    )
    crush_data = root / ".local" / "share" / "crush"
    crush_data.mkdir(parents=True)
    (crush_data / "crush.json").write_text(
        json.dumps({"token": DUMMIES["github_token_classic"]}),
        encoding="utf-8",
    )

    # --- llm CLI: ~/.config/io.datasette.llm -------------------------------
    # llm keeps the provider API keys saved by `llm keys set` in
    # keys.json and the prompt / response log in logs.db, both under
    # ~/.config/io.datasette.llm.
    llm_dir = root / ".config" / "io.datasette.llm"
    llm_dir.mkdir(parents=True)
    (llm_dir / "keys.json").write_text(
        json.dumps({"openai": DUMMIES["openai_api_key"]}),
        encoding="utf-8",
    )
    (llm_dir / "logs.db").write_bytes(
        b"SQLite format 3\x00" + DUMMIES["github_token_classic"].encode() + b"\x00"
    )

    # --- Cline: ~/.cline/data ----------------------------------------------
    # Cline keeps provider API keys in data/settings/providers.json,
    # MCP definitions in data/settings/cline_mcp_settings.json, session
    # transcripts under data/sessions/ and the SQLite session store
    # under data/db/, all below ~/.cline.
    cline_settings = root / ".cline" / "data" / "settings"
    cline_settings.mkdir(parents=True)
    (cline_settings / "providers.json").write_text(
        json.dumps({"openai": DUMMIES["openai_api_key"]}),
        encoding="utf-8",
    )
    (cline_settings / "cline_mcp_settings.json").write_text(
        json.dumps({"mcpServers": {"fixture": {"env": {"api_key": DUMMIES["generic_assignment"]}}}}),
        encoding="utf-8",
    )
    cline_sessions = root / ".cline" / "data" / "sessions"
    cline_sessions.mkdir(parents=True)
    (cline_sessions / "cline-session-fixture.json").write_text(
        json.dumps({"text": DUMMIES["anthropic_api_key"]}),
        encoding="utf-8",
    )
    cline_db = root / ".cline" / "data" / "db"
    cline_db.mkdir(parents=True)
    (cline_db / "sessions.db").write_bytes(
        b"SQLite format 3\x00" + DUMMIES["slack_token"].encode() + b"\x00"
    )

    # --- Factory Droid: ~/.factory ------------------------------------------
    # Factory Droid keeps BYOK provider keys in config.json, MCP
    # definitions in mcp.json, session records under sessions/ and
    # logs under logs/, all below ~/.factory.
    factory_dir = root / ".factory"
    factory_dir.mkdir(parents=True)
    (factory_dir / "config.json").write_text(
        json.dumps({"customModels": [{"apiKey": DUMMIES["openai_api_key"]}]}),
        encoding="utf-8",
    )
    (factory_dir / "mcp.json").write_text(
        json.dumps({"mcpServers": {"fixture": {"env": {"token": DUMMIES["slack_token"]}}}}),
        encoding="utf-8",
    )
    factory_sessions = factory_dir / "sessions"
    factory_sessions.mkdir(parents=True)
    (factory_sessions / "factory-session-fixture.jsonl").write_text(
        _jsonl_line(DUMMIES["anthropic_api_key"]),
        encoding="utf-8",
    )
    factory_logs = factory_dir / "logs"
    factory_logs.mkdir(parents=True)
    (factory_logs / "factory-fixture.log").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- aichat: ~/.config/aichat -------------------------------------------
    # aichat keeps plaintext client api_key entries in config.yaml,
    # the saved message history in messages.md, session records
    # under sessions/ and RAG definitions under rags/.
    aichat_dir = root / ".config" / "aichat"
    aichat_dir.mkdir(parents=True)
    (aichat_dir / "config.yaml").write_text(
        "clients:\n  - type: perplexity\n    api_key: " + DUMMIES["perplexity_api_key"] + "\n",
        encoding="utf-8",
    )
    (aichat_dir / "messages.md").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    aichat_sessions = aichat_dir / "sessions"
    aichat_sessions.mkdir(parents=True)
    (aichat_sessions / "aichat-session-fixture.yaml").write_text(
        "messages:\n  - content: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )
    aichat_rags = aichat_dir / "rags"
    aichat_rags.mkdir(parents=True)
    (aichat_rags / "aichat-rag-fixture.yaml").write_text(
        "embedding_model: fixture\napi_key: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- vibe: ~/.vibe -------------------------------------------------------
    # Mistral Vibe keeps its user config (config.toml), the .env
    # file, the OIDC token store (oidc_tokens.json), the prompt
    # history (vibehistory) and session logs under logs/ in
    # ~/.vibe.
    vibe_dir = root / ".vibe"
    vibe_dir.mkdir(parents=True)
    (vibe_dir / "config.toml").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    (vibe_dir / ".env").write_text(
        "MISTRAL_API_KEY=" + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )
    (vibe_dir / "oidc_tokens.json").write_text(
        '{"access_token": "' + DUMMIES["github_token_classic"] + '"}\n',
        encoding="utf-8",
    )
    (vibe_dir / "vibehistory").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    vibe_logs = vibe_dir / "logs" / "session"
    vibe_logs.mkdir(parents=True)
    (vibe_logs / "vibe-session-fixture.log").write_text(
        "prompt: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )

    # --- pi: ~/.pi/agent -----------------------------------------------------
    # Pi keeps its credential store (auth.json), model/provider
    # config (models.json), session transcripts under sessions/
    # and the diagnostics log (pi-debug.log) in ~/.pi/agent.
    pi_dir = root / ".pi" / "agent"
    pi_dir.mkdir(parents=True)
    (pi_dir / "auth.json").write_text(
        '{"anthropic": {"type": "api_key", "key": "' + DUMMIES["anthropic_api_key"] + '"}}\n',
        encoding="utf-8",
    )
    (pi_dir / "models.json").write_text(
        '{"providers": {"fixture": {"apiKey": "' + DUMMIES["openai_api_key"] + '"}}}\n',
        encoding="utf-8",
    )
    pi_sessions = pi_dir / "sessions" / "--home-fixture--"
    pi_sessions.mkdir(parents=True)
    (pi_sessions / "pi-session-fixture.jsonl").write_text(
        "prompt: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (pi_dir / "pi-debug.log").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- kimi: ~/.kimi-code --------------------------------------------------
    # Kimi Code keeps its user config (config.toml), the OAuth
    # credential stores under credentials/, session transcripts
    # (wire.jsonl) under sessions/, the global log under logs/
    # and input histories under user-history/ in ~/.kimi-code.
    kimi_dir = root / ".kimi-code"
    kimi_dir.mkdir(parents=True)
    (kimi_dir / "config.toml").write_text(
        'api_key = "' + DUMMIES["slack_token"] + '"\n',
        encoding="utf-8",
    )
    kimi_creds = kimi_dir / "credentials"
    kimi_creds.mkdir(parents=True)
    (kimi_creds / "kimi-credential-fixture.json").write_text(
        '{"access_token": "' + DUMMIES["anthropic_api_key"] + '"}\n',
        encoding="utf-8",
    )
    kimi_wire = kimi_dir / "sessions" / "wd_fixture" / "session-fixture" / "agents" / "main"
    kimi_wire.mkdir(parents=True)
    (kimi_wire / "kimi-wire-fixture.jsonl").write_text(
        "prompt: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    kimi_logs = kimi_dir / "logs"
    kimi_logs.mkdir(parents=True)
    (kimi_logs / "kimi-code.log").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    kimi_history = kimi_dir / "user-history"
    kimi_history.mkdir(parents=True)
    (kimi_history / "kimi-history-fixture.jsonl").write_text(
        "prompt: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- openhands: ~/.openhands ---------------------------------------------
    # OpenHands keeps agent_settings.json (LLM block can carry an API
    # key), mcp.json and legacy settings.json at the top level of
    # ~/.openhands, and conversation history under conversations/.
    openhands_dir = root / ".openhands"
    openhands_dir.mkdir(parents=True)
    (openhands_dir / "agent_settings.json").write_text(
        '{"llm": {"api_key": "' + DUMMIES["anthropic_api_key"] + '"}}\n',
        encoding="utf-8",
    )
    openhands_conv = openhands_dir / "conversations" / "conv-fixture"
    openhands_conv.mkdir(parents=True)
    (openhands_conv / "openhands-conversation-fixture.jsonl").write_text(
        "prompt: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (openhands_dir / "settings.json").write_text(
        '{"llm_api_key": "' + DUMMIES["openai_api_key"] + '"}\n',
        encoding="utf-8",
    )


    # --- zed: ~/.local/share/zed + ~/.config/zed ---------------------------
    # Zed keeps native agent threads in threads/threads.db and the
    # historical text threads as conversations/*.zed.json, and its
    # user settings (context_servers env blocks) in ~/.config/zed.
    zed_dir = root / ".local" / "share" / "zed"
    zed_threads = zed_dir / "threads"
    zed_threads.mkdir(parents=True)
    (zed_threads / "threads.db").write_text(
        "thread: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    zed_conv = zed_dir / "conversations"
    zed_conv.mkdir(parents=True)
    (zed_conv / "zed-conversation-fixture.zed.json").write_text(
        "prompt: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    zed_config_dir = root / ".config" / "zed"
    zed_config_dir.mkdir(parents=True)
    (zed_config_dir / "settings.json").write_text(
        '{"context_servers": {"fixture": {"env": {"API_TOKEN": "' + DUMMIES["openai_api_key"] + '"}}}}\n',
        encoding="utf-8",
    )


    # --- tabby: ~/.tabby ---------------------------------------------------
    # TabbyML keeps config.toml (http model blocks with plaintext
    # api_key) and the daily event logs under events/ in ~/.tabby.
    tabby_dir = root / ".tabby"
    tabby_dir.mkdir(parents=True)
    (tabby_dir / "config.toml").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    tabby_events = tabby_dir / "events"
    tabby_events.mkdir(parents=True)
    (tabby_events / "tabby-event-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- lmstudio: ~/.lmstudio ----------------------------------------------
    # LM Studio keeps saved chats as JSON under conversations/ and
    # saved presets under config-presets/ in ~/.lmstudio.
    lmstudio_dir = root / ".lmstudio"
    lmstudio_dir.mkdir(parents=True)
    (lmstudio_dir / "lmstudio-settings-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    lmstudio_conversations = lmstudio_dir / "conversations"
    lmstudio_conversations.mkdir(parents=True)
    (lmstudio_conversations / "lmstudio-conversation-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    lmstudio_presets = lmstudio_dir / "config-presets"
    lmstudio_presets.mkdir(parents=True)
    (lmstudio_presets / "lmstudio-preset-fixture.json").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )


    # --- jan: ~/.local/share/Jan/data ---------------------------------------
    # Jan keeps each chat thread as messages.jsonl + thread.json under
    # threads/<thread_id>/, the app log under logs/, and assistant
    # records under assistants/ in its Linux data folder.
    jan_dir = root / ".local" / "share" / "Jan" / "data"
    jan_dir.mkdir(parents=True)
    (jan_dir / "jan-settings-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    jan_thread = jan_dir / "threads" / "jan_thread_fixture"
    jan_thread.mkdir(parents=True)
    (jan_thread / "jan-messages-fixture.jsonl").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    jan_logs = jan_dir / "logs"
    jan_logs.mkdir(parents=True)
    (jan_logs / "jan-app-fixture.log").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- roo: ~/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline --
    # Roo Code keeps each task's api_conversation_history.json /
    # ui_messages.json under tasks/<task_id>/ and the MCP server
    # definitions in settings/cline_mcp_settings.json inside the host
    # editor's global storage.
    roo_dir = (
        root / ".config" / "Code" / "User" / "globalStorage"
        / "rooveterinaryinc.roo-cline"
    )
    roo_dir.mkdir(parents=True)
    (roo_dir / "roo-state-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    roo_task = roo_dir / "tasks" / "roo_task_fixture"
    roo_task.mkdir(parents=True)
    (roo_task / "roo-conversation-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    roo_settings = roo_dir / "settings"
    roo_settings.mkdir(parents=True)
    (roo_settings / "roo-mcp-fixture.json").write_text(
        '{"mcpServers": {"fixture": {"env": {"API_KEY": "' + DUMMIES["openai_api_key"] + '"}}}}\n',
        encoding="utf-8",
    )

    # --- clineext: ~/.config/Code/User/globalStorage/saoudrizwan.claude-dev
    # The Cline VS Code extension keeps each task's
    # api_conversation_history.json under tasks/<task_id>/, the task
    # index under state/, and the MCP definitions in
    # settings/cline_mcp_settings.json inside the host editor's
    # global storage.
    clineext_dir = (
        root / ".config" / "Code" / "User" / "globalStorage"
        / "saoudrizwan.claude-dev"
    )
    clineext_dir.mkdir(parents=True)
    (clineext_dir / "clineext-state-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    clineext_task = clineext_dir / "tasks" / "clineext_task_fixture"
    clineext_task.mkdir(parents=True)
    (clineext_task / "clineext-conversation-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    clineext_settings = clineext_dir / "settings"
    clineext_settings.mkdir(parents=True)
    (clineext_settings / "clineext-mcp-fixture.json").write_text(
        '{"mcpServers": {"fixture": {"env": {"API_KEY": "' + DUMMIES["openai_api_key"] + '"}}}}\n',
        encoding="utf-8",
    )
    clineext_state = clineext_dir / "state"
    clineext_state.mkdir(parents=True)
    (clineext_state / "clineext-history-fixture.json").write_text(
        "curl -H 'Authorization: Bearer " + DUMMIES["bearer_token"] + "'\n",
        encoding="utf-8",
    )

    # --- kiloext: ~/.config/Code/User/globalStorage/kilocode.kilo-code
    # The Kilo Code VS Code extension keeps each task's
    # api_conversation_history.json under tasks/<task_id>/ and the
    # MCP definitions in settings/mcp_settings.json inside the host
    # editor's global storage.
    kiloext_dir = (
        root / ".config" / "Code" / "User" / "globalStorage"
        / "kilocode.kilo-code"
    )
    kiloext_dir.mkdir(parents=True)
    (kiloext_dir / "kiloext-state-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    kiloext_task = kiloext_dir / "tasks" / "kiloext_task_fixture"
    kiloext_task.mkdir(parents=True)
    (kiloext_task / "kiloext-conversation-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    kiloext_settings = kiloext_dir / "settings"
    kiloext_settings.mkdir(parents=True)
    (kiloext_settings / "kiloext-mcp-fixture.json").write_text(
        '{"mcpServers": {"fixture": {"env": {"API_KEY": "' + DUMMIES["openai_api_key"] + '"}}}}\n',
        encoding="utf-8",
    )

    # --- cherry: ~/.config/CherryStudio -----------------------------------
    # Cherry Studio keeps its v2 conversations / agent sessions /
    # provider settings in Data/cherrystudio.sqlite, the agent
    # session transcripts under Data/Agents/, top-level settings
    # records, and app logs under logs/.
    cherry_dir = root / ".config" / "CherryStudio"
    cherry_data = cherry_dir / "Data"
    cherry_data.mkdir(parents=True)
    (cherry_data / "cherrystudio.sqlite").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (cherry_dir / "cherry-settings-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    cherry_agent = cherry_data / "Agents" / "cherry_agent_fixture"
    cherry_agent.mkdir(parents=True)
    (cherry_agent / "cherry-agent-fixture.jsonl").write_text(
        "curl -H 'Authorization: Bearer " + DUMMIES["bearer_token"] + "'\n",
        encoding="utf-8",
    )
    cherry_logs = cherry_dir / "logs"
    cherry_logs.mkdir(parents=True)
    (cherry_logs / "cherry-app-fixture.log").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- claudedesktop: ~/.config/Claude ----------------------------------
    # Claude Desktop keeps claude_desktop_config.json (MCP server
    # definitions whose env blocks can carry plaintext secrets),
    # other top-level settings records, and app logs under logs/.
    claudedesktop_dir = root / ".config" / "Claude"
    claudedesktop_dir.mkdir(parents=True)
    (claudedesktop_dir / "claude_desktop_config.json").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    (claudedesktop_dir / "claudedesktop-settings-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    claudedesktop_logs = claudedesktop_dir / "logs"
    claudedesktop_logs.mkdir(parents=True)
    (claudedesktop_logs / "claudedesktop-mcp-fixture.log").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- openwebui: ~/.open-webui ---------------------------------------
    # Open WebUI keeps webui.db (users, chats and persisted settings
    # including provider API keys), audit.log and top-level records in
    # its DATA_DIR folder (the docs use ~/.open-webui as the example).
    openwebui_dir = root / ".open-webui"
    openwebui_dir.mkdir(parents=True)
    (openwebui_dir / "webui.db").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (openwebui_dir / "openwebui-settings-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    (openwebui_dir / "audit.log").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- gpt4all: ~/.local/share/nomic.ai/GPT4All ----------------------
    # GPT4All keeps saved conversations as gpt4all-*.chat files and the
    # LocalDocs index in a localdocs_v*.db database in its data folder.
    gpt4all_dir = root / ".local" / "share" / "nomic.ai" / "GPT4All"
    gpt4all_dir.mkdir(parents=True)
    (gpt4all_dir / "gpt4all-chat-fixture.chat").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (gpt4all_dir / "localdocs_v1.db").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    (gpt4all_dir / "log.txt").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- ollama: ~/.ollama ---------------------------------------------
    # Ollama keeps the CLI REPL prompt history in the suffix-less
    # `history` file, `config.json`, and the app/server logs under logs/.
    ollama_dir = root / ".ollama"
    (ollama_dir / "logs").mkdir(parents=True)
    (ollama_dir / "history").write_text(
        "prompt: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (ollama_dir / "config.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    (ollama_dir / "logs" / "ollama-server-fixture.log").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- oterm: ~/.local/share/oterm -----------------------------------
    # oterm keeps config.json, the chat-session store.db and the
    # memory store in its data folder, plus saved logs under logs/.
    oterm_dir = root / ".local" / "share" / "oterm"
    (oterm_dir / "logs").mkdir(parents=True)
    (oterm_dir / "store.db").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (oterm_dir / "config.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    (oterm_dir / "logs" / "oterm-fixture.log").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- chatbox: ~/.config/Chatbox -----------------------------------
    # Chatbox keeps config.json (provider API keys entered in Settings),
    # other top-level settings records and app logs under logs/.
    chatbox_dir = root / ".config" / "Chatbox"
    (chatbox_dir / "logs").mkdir(parents=True)
    (chatbox_dir / "config.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (chatbox_dir / "chatbox-settings-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    (chatbox_dir / "logs" / "chatbox-fixture.log").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )


    # --- deepchat: ~/.config/DeepChat ---------------------------------
    # DeepChat keeps app_db/agent.db (provider / MCP settings and chat
    # projections), top-level JSON records such as app-settings.json
    # and the native session history under dim/.
    deepchat_dir = root / ".config" / "DeepChat"
    (deepchat_dir / "app_db").mkdir(parents=True)
    (deepchat_dir / "dim").mkdir(parents=True)
    (deepchat_dir / "app_db" / "agent.db").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (deepchat_dir / "deepchat-mcp-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    (deepchat_dir / "dim" / "deepchat-session-fixture.jsonl").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- sillytavern: ~/SillyTavern/data/<user> ------------------------
    # SillyTavern keeps each user's secrets.json (the plaintext
    # provider API-key store) and settings.json at the root of the
    # user folder under the data root, the chat transcripts under
    # chats/ and the backups under backups/.
    st_user = root / "SillyTavern" / "data" / "default-user"
    (st_user / "chats").mkdir(parents=True)
    (st_user / "backups").mkdir(parents=True)
    (st_user / "secrets.json").write_text(
        json.dumps({"api_key_openai": DUMMIES["openai_api_key"]}),
        encoding="utf-8",
    )
    (st_user / "settings.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (st_user / "chats" / "sillytavern-chat-fixture.jsonl").write_text(
        'api_key = "' + DUMMIES["slack_token"] + '"\n',
        encoding="utf-8",
    )
    (st_user / "backups" / "sillytavern-backup-fixture.json").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- textgen: ~/text-generation-webui/user_data -------------------
    # text-generation-webui saves conversation histories as JSON
    # logs under user_data/logs/, UI settings under user_data/settings/
    # and persistent flags (which can include --api-key) in
    # user_data/CMD_FLAGS.txt.
    tg_data = root / "text-generation-webui" / "user_data"
    (tg_data / "logs" / "chat").mkdir(parents=True)
    (tg_data / "logs" / "instruct").mkdir(parents=True)
    (tg_data / "settings").mkdir(parents=True)
    (tg_data / "CMD_FLAGS.txt").write_text(
        "--api-key " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (tg_data / "settings" / "textgen-settings-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (tg_data / "logs" / "chat" / "textgen-chat-fixture.json").write_text(
        'api_key = "' + DUMMIES["slack_token"] + '"\n',
        encoding="utf-8",
    )
    (tg_data / "logs" / "instruct" / "textgen-instruct-fixture.json").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- letta: ~/.letta ---------------------------------------------
    # Letta Code keeps settings.json and sessions.jsonl at the top
    # level of ~/.letta (the V1 server kept letta.db there), the
    # flattened transcripts under transcripts/ and the local
    # backend's message histories and provider auth under
    # lc-local-backend/.
    letta_dir = root / ".letta"
    (letta_dir / "transcripts" / "agent-fixture" / "conv-fixture").mkdir(parents=True)
    (letta_dir / "lc-local-backend" / "conversations" / "conv-fixture").mkdir(parents=True)
    (letta_dir / "lc-local-backend" / "providers").mkdir(parents=True)
    (letta_dir / "letta.db").write_text(
        "history: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (letta_dir / "sessions.jsonl").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (letta_dir / "transcripts" / "agent-fixture" / "conv-fixture" / "letta-transcript-fixture.jsonl").write_text(
        'api_key = "' + DUMMIES["slack_token"] + '"\n',
        encoding="utf-8",
    )
    (letta_dir / "lc-local-backend" / "conversations" / "conv-fixture" / "letta-messages-fixture.jsonl").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    (letta_dir / "lc-local-backend" / "providers" / "letta-provider-auth-fixture.json").write_text(
        json.dumps({"api_key": DUMMIES["anthropic_api_key"]}),
        encoding="utf-8",
    )

    # --- tenere: ~/.config/tenere + ~/.local/share/tenere ------------
    # Tenere keeps config.toml (whose [chatgpt] openai_api_key can be
    # a plaintext API key) in the OS config folder and every saved
    # chat as an extensionless tenere.archive-<index> file in the OS
    # data folder.
    tenere_config_dir = root / ".config" / "tenere"
    tenere_config_dir.mkdir(parents=True)
    (tenere_config_dir / "config.toml").write_text(
        'openai_api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    tenere_data_dir = root / ".local" / "share" / "tenere"
    tenere_data_dir.mkdir(parents=True)
    (tenere_data_dir / "tenere.archive-0").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    (tenere_data_dir / "tenere.archive-1").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- smartcat: ~/.config/smartcat ---------------------------------
    # smartcat keeps .api_configs.toml (per-provider plaintext api_key
    # entries), prompts.toml and conversation.toml (the latest chat)
    # together in its single config folder.
    smartcat_dir = root / ".config" / "smartcat"
    smartcat_dir.mkdir(parents=True)
    (smartcat_dir / ".api_configs.toml").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    (smartcat_dir / "conversation.toml").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- konsolai: ~/.config/konsolai ---------------------------------
    # Konsolai keeps the extensionless secrets file (plaintext API
    # keys saved by /set key) and config.yaml in its XDG config
    # folder; /set default rewrites leave timestamped
    # config.yaml.bak-* backups with the same content.
    konsolai_dir = root / ".config" / "konsolai"
    konsolai_dir.mkdir(parents=True)
    (konsolai_dir / "secrets").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    (konsolai_dir / "config.yaml.bak-20261209-101500").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- lemonpie: ~/.config/lemonpie + ~/.local/share/lemonpie/sessions
    # LemonPie keeps its config (with the server URL) in the XDG
    # config folder and every chat session's history under the
    # sessions/ folder of the XDG data folder.
    lemonpie_config_dir = root / ".config" / "lemonpie"
    lemonpie_config_dir.mkdir(parents=True)
    (lemonpie_config_dir / "config.json").write_text(
        json.dumps({"api_key": DUMMIES["openai_api_key"]}) + "\n",
        encoding="utf-8",
    )
    lemonpie_sessions_dir = root / ".local" / "share" / "lemonpie" / "sessions"
    lemonpie_sessions_dir.mkdir(parents=True)
    (lemonpie_sessions_dir / "session-fixture.jsonl").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- yaicli: ~/.config/yaicli/config.ini + ~/.yaicli_history
    # YAICLI keeps the provider API key in plaintext in its INI
    # config file and the interaction history in a loose
    # home-root file.
    yaicli_config_dir = root / ".config" / "yaicli"
    yaicli_config_dir.mkdir(parents=True)
    (yaicli_config_dir / "config.ini").write_text(
        "[core]\nAPI_KEY=" + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (root / ".yaicli_history").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- parllama: ~/.parllama (.env + saved chat session JSON)
    # PAR LLAMA keeps its .env variable file and its saved chat
    # session JSON files in the data directory, which defaults
    # to ~/.parllama.
    parllama_dir = root / ".parllama"
    parllama_chats_dir = parllama_dir / "chats"
    parllama_chats_dir.mkdir(parents=True)
    (parllama_dir / ".env").write_text(
        "OPENAI_API_KEY=" + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (parllama_chats_dir / "parllama-chat-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- langflow: ~/.langflow (config folder)
    langflow_dir = root / ".langflow"
    langflow_data = langflow_dir / "data"
    langflow_data.mkdir(parents=True)
    (langflow_data / "database.db").write_text(
        "credential: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    langflow_logs = langflow_dir / "logs"
    langflow_logs.mkdir()
    (langflow_logs / "langflow.log").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- n8n: ~/.n8n (user folder)
    n8n_dir = root / ".n8n"
    n8n_dir.mkdir(parents=True)
    (n8n_dir / "database.sqlite").write_text(
        "credential: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (n8n_dir / "config").write_text(
        '{"encryptionKey": "' + DUMMIES["openai_api_key"] + '"}\n',
        encoding="utf-8",
    )
    n8n_logs = n8n_dir / "logs"
    n8n_logs.mkdir()
    (n8n_logs / "n8n.log").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- atomic-agent: ~/.atomic-agent (state directory)
    atomic_dir = root / ".atomic-agent"
    atomic_dir.mkdir(parents=True)
    (atomic_dir / ".env").write_text(
        "OPENAI_API_KEY=" + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (atomic_dir / "config.json").write_text(
        "apiKey: " + DUMMIES["perplexity_api_key"] + "\n",
        encoding="utf-8",
    )
    (atomic_dir / "sessions.sqlite").write_text(
        "credential: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (atomic_dir / "memory.sqlite").write_text(
        "apiKey: " + DUMMIES["groq_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- kaggle: ~/.kaggle (config directory)
    kaggle_dir = root / ".kaggle"
    kaggle_dir.mkdir(parents=True)
    (kaggle_dir / "kaggle.json").write_text(
        '{"username": "fixture-user", "key": "' + DUMMIES["openai_api_key"] + '"}\n',
        encoding="utf-8",
    )
    (kaggle_dir / "access_token").write_text(
        DUMMIES["groq_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- tabnine: ~/.tabnine (home directory)
    tabnine_dir = root / ".tabnine"
    (tabnine_dir / "opencode" / "config").mkdir(parents=True)
    (tabnine_dir / "opencode" / "config" / "opencode.json").write_text(
        "apiKey: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (tabnine_dir / "agent").mkdir(parents=True)
    (tabnine_dir / "agent" / "settings.json").write_text(
        "apiKey: " + DUMMIES["groq_api_key"] + "\n",
        encoding="utf-8",
    )
    (tabnine_dir / "mcp_servers.json").write_text(
        "credential: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- nodered: ~/.node-red (user directory)
    nodered_dir = root / ".node-red"
    nodered_dir.mkdir(parents=True)
    (nodered_dir / "flows_cred.json").write_text(
        "credential: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (nodered_dir / "settings.js").write_text(
        'credentialSecret: "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    (nodered_dir / ".config.runtime.json").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- flowise: ~/.flowise (server data folder)
    # Flowise's SQLite database holds the saved Credentials
    # (provider API keys) and chat records, and its server logs
    # sit under logs/ in the same data folder.
    flowise_dir = root / ".flowise"
    flowise_dir.mkdir(parents=True)
    (flowise_dir / "database.sqlite").write_text(
        "credential: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    flowise_logs = flowise_dir / "logs"
    flowise_logs.mkdir()
    (flowise_logs / "flowise.log").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- witsy: ~/.config/Witsy (Electron userData folder)
    # Witsy's primary config settings.json can carry literal
    # secrets in MCP server env / header blocks, and the bundled
    # CLI persists its configuration and truncated conversation
    # history in cli.json in the same userData folder.
    witsy_dir = root / ".config" / "Witsy"
    witsy_dir.mkdir(parents=True)
    (witsy_dir / "settings.json").write_text(
        json.dumps({"mcp": {"servers": {"fixture": {"headers": {"Authorization": "Bearer " + DUMMIES["bearer_token"]}}}}}),
        encoding="utf-8",
    )
    (witsy_dir / "cli.json").write_text(
        "history: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- msty: ~/.config/Msty (Default workspace in the app data folder)
    # Msty's Default workspace lives in the app data folder and holds
    # msty.db (all chat history) and, when keychain storage is
    # unchecked, api_keys.json with the provider keys in plaintext.
    msty_dir = root / ".config" / "Msty"
    msty_dir.mkdir(parents=True)
    (msty_dir / "api_keys.json").write_text(
        json.dumps({"openai": DUMMIES["openai_api_key"]}),
        encoding="utf-8",
    )
    (msty_dir / "msty.db").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- devin: ~/.config/devin + ~/.local/share/devin
    # Devin CLI keeps its MCP config (whose server env blocks can
    # carry plaintext secrets) in ~/.config/devin/mcp_config.json
    # and the persistent plaintext API token from `devin auth
    # login` in ~/.local/share/devin/credentials.toml.
    devin_config_dir = root / ".config" / "devin"
    devin_config_dir.mkdir(parents=True)
    (devin_config_dir / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"fixture": {"env": {"OPENAI_API_KEY": DUMMIES["openai_api_key"]}}}}),
        encoding="utf-8",
    )
    devin_data_dir = root / ".local" / "share" / "devin"
    devin_data_dir.mkdir(parents=True)
    (devin_data_dir / "credentials.toml").write_text(
        'api_token = "' + DUMMIES["github_token_classic"] + '"\n',
        encoding="utf-8",
    )

    # --- nanocoder: ~/.config/nanocoder + ~/.local/share/nanocoder
    # Nanocoder keeps its plaintext provider apiKey in the
    # agents.config.json of its config folder and its full
    # auto-saved conversation history under sessions/ in its
    # data folder.
    nanocoder_config_dir = root / ".config" / "nanocoder"
    nanocoder_config_dir.mkdir(parents=True)
    (nanocoder_config_dir / "agents.config.json").write_text(
        '{\"providers\": [{\"name\": \"fixture\", \"apiKey\": \"'
        + DUMMIES["openai_api_key"] + '\"}]}\n',
        encoding="utf-8",
    )
    nanocoder_sessions_dir = root / ".local" / "share" / "nanocoder" / "sessions"
    nanocoder_sessions_dir.mkdir(parents=True)
    (nanocoder_sessions_dir / "nanocoder-session-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- khoj: ~/.khoj (khoj.yml config + conversation log)
    # Khoj keeps its plaintext provider key in ~/.khoj/khoj.yml
    # and its full conversation record in the conversation
    # log file under processor/conversation/.
    khoj_dir = root / ".khoj"
    khoj_conv_dir = khoj_dir / "processor" / "conversation"
    khoj_conv_dir.mkdir(parents=True)
    (khoj_dir / "khoj.yml").write_text(
        "processor:\n  conversation:\n    openai-api-key: "
        + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (khoj_conv_dir / "khoj-conversation-logs-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- elia: ~/.config/elia + ~/.local/share/elia --------------------
    # Elia keeps config.toml (whose [[models]] entries can carry a
    # plaintext api_key) in the XDG config folder and every
    # conversation in the elia.sqlite database in the XDG data folder.
    elia_config_dir = root / ".config" / "elia"
    elia_config_dir.mkdir(parents=True)
    (elia_config_dir / "config.toml").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    elia_data_dir = root / ".local" / "share" / "elia"
    elia_data_dir.mkdir(parents=True)
    (elia_data_dir / "elia.sqlite").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (elia_data_dir / "elia-fixture.jsonl").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )


    # --- chatgptcli: ~/.chatgpt-cli -----------------------------------
    # chatgpt-cli keeps config.yaml (plaintext api_key), one JSON
    # history file per thread under history/ and the response cache
    # under cache/, all inside ~/.chatgpt-cli.
    chatgptcli_dir = root / ".chatgpt-cli"
    chatgptcli_dir.mkdir(parents=True)
    (chatgptcli_dir / "config.yaml").write_text(
        'api_key: "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    chatgptcli_history = chatgptcli_dir / "history"
    chatgptcli_history.mkdir()
    (chatgptcli_history / "chatgptcli-thread-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    chatgptcli_cache = chatgptcli_dir / "cache"
    chatgptcli_cache.mkdir()
    (chatgptcli_cache / "chatgptcli-cache-fixture.json").write_text(
        "cache: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )

    # --- mel: ~/.mel + ~/.local/share/mel ---------------------------
    # Mel keeps settings.json and tab configs under ~/.mel, and the
    # suffix-less auth_token sign-in token, the Drive objects under
    # drive/ and the saved conversations under
    # accounts/<account>/conversations/ under ~/.local/share/mel.
    mel_config_dir = root / ".mel"
    mel_config_dir.mkdir(parents=True)
    (mel_config_dir / "settings.json").write_text(
        "key: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )
    mel_data_dir = root / ".local" / "share" / "mel"
    mel_data_dir.mkdir(parents=True)
    (mel_data_dir / "auth_token").write_text(
        DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    mel_drive = mel_data_dir / "drive"
    mel_drive.mkdir()
    (mel_drive / "mel-drive-fixture.json").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    mel_convo = mel_data_dir / "accounts" / "local" / "conversations"
    mel_convo.mkdir(parents=True)
    (mel_convo / "mel-conversation-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )

    # --- yottacode: ~/.yottacode -----------------------------------
    # YottaCode keeps its OAuth token stores under auth/, the saved
    # conversations under sessions/ (with index.sqlite as the FTS5
    # index over them), the agent-managed memories under memory/ and
    # config.toml at the top level of ~/.yottacode. The checkpoints/
    # snapshot store stays out of scope.
    yotta_dir = root / ".yottacode"
    yotta_dir.mkdir(parents=True)
    (yotta_dir / "config.toml").write_text(
        "key: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (yotta_dir / "index.sqlite").write_bytes(
        b"SQLite format 3\x00" + DUMMIES["github_token_classic"].encode() + b"\n"
    )
    yotta_auth = yotta_dir / "auth"
    yotta_auth.mkdir()
    (yotta_auth / "yottacode-auth-fixture.json").write_text(
        "token: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )
    yotta_sessions = yotta_dir / "sessions"
    yotta_sessions.mkdir()
    (yotta_sessions / "yottacode-session-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    yotta_memory = yotta_dir / "memory" / "projects" / "fixture" / "subagents"
    yotta_memory.mkdir(parents=True)
    (yotta_memory / "yottacode-subagent-fixture.jsonl").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- iflow: ~/.iflow -------------------------------------------
    # iFlow CLI keeps settings.json (plaintext apiKey) at the top
    # level of ~/.iflow, per-project session transcripts under
    # projects/ and ACP-mode conversations under acp/sessions/.
    # The snapshots/ and cache/ checkpoint stores stay out of scope.
    iflow_dir = root / ".iflow"
    iflow_dir.mkdir(parents=True)
    (iflow_dir / "iflow-settings-fixture.json").write_text(
        "token: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )
    iflow_projects = iflow_dir / "projects" / "fixture"
    iflow_projects.mkdir(parents=True)
    (iflow_projects / "iflow-session-fixture.jsonl").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    iflow_acp = iflow_dir / "acp" / "sessions"
    iflow_acp.mkdir(parents=True)
    (iflow_acp / "iflow-acp-fixture.json").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- codebuddy: ~/.codebuddy -----------------------------------
    # CodeBuddy Code keeps settings.json / mcp.json and
    # history.jsonl at the top level of ~/.codebuddy, per-project
    # session transcripts under projects/ and logs under logs/.
    # The agents/ / rules/ / skills/ definitions and file-history/
    # snapshots stay out of scope. The home-root ~/.codebuddy.json
    # main config is scanned as well.
    codebuddy_dir = root / ".codebuddy"
    codebuddy_dir.mkdir(parents=True)
    (codebuddy_dir / "codebuddy-settings-fixture.json").write_text(
        "token: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )
    codebuddy_projects = codebuddy_dir / "projects" / "fixture"
    codebuddy_projects.mkdir(parents=True)
    (codebuddy_projects / "codebuddy-session-fixture.jsonl").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    codebuddy_logs = codebuddy_dir / "logs"
    codebuddy_logs.mkdir(parents=True)
    (codebuddy_logs / "codebuddy-log-fixture.log").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    (root / ".codebuddy.json").write_text(
        "token: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- anixcode: ~/.config/anixcode ------------------------------
    # anixcode keeps settings.json, auth.json (API keys) and
    # sessions.db at the top level of ~/.config/anixcode. The
    # commands/ definition tree stays out of scope.
    anixcode_dir = root / ".config" / "anixcode"
    anixcode_dir.mkdir(parents=True)
    (anixcode_dir / "anixcode-auth-fixture.json").write_text(
        "token: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )
    (anixcode_dir / "anixcode-settings-fixture.json").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    (anixcode_dir / "anixcode-sessions-fixture.db").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )

    # --- shellix: ~/.config/shellix -------------------------------
    # Shellix stores its OpenRouter API key in plaintext in
    # ~/.config/shellix/config.json, the sole source of its API
    # key / model configuration.
    shellix_dir = root / ".config" / "shellix"
    shellix_dir.mkdir(parents=True)
    (shellix_dir / "shellix-config-fixture.json").write_text(
        "api_key: " + DUMMIES["openrouter_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- k8sgpt: ~/.config/k8sgpt + ~/.k8sgpt.yaml -----------------
    # K8sGPT stores its config, including the provider API keys in
    # plaintext, in k8sgpt.yaml under ~/.config/k8sgpt (Linux);
    # the legacy home-root ~/.k8sgpt.yaml is migrated on startup.
    k8sgpt_dir = root / ".config" / "k8sgpt"
    k8sgpt_dir.mkdir(parents=True)
    (k8sgpt_dir / "k8sgpt-config-fixture.yaml").write_text(
        "password: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (root / ".k8sgpt.yaml").write_text(
        "password: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- cody: ~/.config/Code/User/globalStorage/state.vscdb -------
    # Cody (sourcegraph.cody-ai) keeps its chat history in the
    # editor's global state database state.vscdb, not in files
    # inside its own extension folder.
    cody_dir = root / ".config" / "Code" / "User" / "globalStorage"
    cody_dir.mkdir(parents=True, exist_ok=True)
    (cody_dir / "state.vscdb").write_text(
        "cody-local-chatHistory-v2 chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- void: ~/.config/Void/User/globalStorage/state.vscdb -------
    # Void (the VS Code fork) keeps its AI chat threads in the
    # editor's global state database state.vscdb under its own
    # "Void" user-data root, not under the Code roots.
    void_dir = root / ".config" / "Void" / "User" / "globalStorage"
    void_dir.mkdir(parents=True, exist_ok=True)
    (void_dir / "state.vscdb").write_text(
        "void.chatThreadStorageII chat: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- qoder: ~/.qoder + Qoder IDE state.vscdb ------------------
    # Qoder CLI keeps settings.json at the top level of ~/.qoder
    # and one JSONL transcript per session under
    # projects/<project>/, with the session state in
    # projects/<project>/<session-id>/state.json. The Qoder IDE
    # (a VS Code fork) keeps its chats in state.vscdb under its
    # own "Qoder" user-data root.
    qoder_dir = root / ".qoder"
    qoder_dir.mkdir(parents=True)
    (qoder_dir / "qoder-settings-fixture.json").write_text(
        "token: " + DUMMIES["anthropic_api_key"] + "\n",
        encoding="utf-8",
    )
    qoder_projects = qoder_dir / "projects" / "fixture"
    qoder_projects.mkdir(parents=True)
    (qoder_projects / "qoder-session-fixture.jsonl").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    qoder_state = qoder_projects / "session-fixture"
    qoder_state.mkdir(parents=True)
    (qoder_state / "qoder-state-fixture.json").write_text(
        "Authorization: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    qoder_ide_dir = root / ".config" / "Qoder" / "User" / "globalStorage"
    qoder_ide_dir.mkdir(parents=True, exist_ok=True)
    (qoder_ide_dir / "state.vscdb").write_text(
        "aicoding-chat-fixture chat: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- trae: ~/.config/Trae/User/... state.vscdb + mcp.json -----
    # Trae (the VS Code fork) keeps per-workspace chats in
    # User/workspaceStorage/<ws>/state.vscdb, global agent state
    # in User/globalStorage/state.vscdb, and MCP definitions in
    # User/mcp.json, all under its own "Trae" user-data root.
    trae_user = root / ".config" / "Trae" / "User"
    trae_global = trae_user / "globalStorage"
    trae_global.mkdir(parents=True, exist_ok=True)
    (trae_global / "state.vscdb").write_text(
        "trae global agent state: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    trae_ws = trae_user / "workspaceStorage" / "fixture"
    trae_ws.mkdir(parents=True, exist_ok=True)
    (trae_ws / "state.vscdb").write_text(
        "trae icube chat: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    (trae_user / "mcp.json").write_text(
        "token: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )

    # --- kiro-ide: ~/.config/Kiro/User/globalStorage/... -----------
    # Kiro IDE (a VS Code fork, distinct from Kiro CLI's ~/.kiro)
    # keeps its agent execution records, .chat files and
    # workspace-sessions under User/globalStorage/kiro.kiroagent/,
    # plus the global/workspace state.vscdb databases, all under
    # its own "Kiro" user-data root.
    kiro_ide_user = root / ".config" / "Kiro" / "User"
    kiro_ide_global = kiro_ide_user / "globalStorage"
    kiro_ide_global.mkdir(parents=True, exist_ok=True)
    (kiro_ide_global / "state.vscdb").write_text(
        "kiro ide global state: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    kiro_ws_sessions = kiro_ide_global / "kiro.kiroagent" / "workspace-sessions"
    kiro_ws_sessions.mkdir(parents=True, exist_ok=True)
    (kiro_ws_sessions / "kiro-ide-session-fixture.json").write_text(
        "kiro ide workspace session: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    kiro_exec_dir = kiro_ide_global / "kiro.kiroagent" / "default" / "fixture"
    kiro_exec_dir.mkdir(parents=True, exist_ok=True)
    (kiro_exec_dir / "kiro-ide-execution-fixture").write_text(
        "kiro ide execution record: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )

    # --- plandex: ~/.plandex-home-v2 ------------------------------
    # The Plandex CLI keeps its sign-in token (auth.json) and
    # accounts.json at the top level of ~/.plandex-home-v2, the
    # per-project current-plans / settings records under
    # <project-id>/, and the provider API keys in
    # <user-id>/<org-id>/creds.json. The cache/ tree is the
    # tiktoken tokenizer cache and stays out of scope.
    plandex_dir = root / ".plandex-home-v2"
    plandex_dir.mkdir(parents=True, exist_ok=True)
    (plandex_dir / "auth.json").write_text(
        "plandex auth: Bearer " + DUMMIES["bearer_token"] + "\n",
        encoding="utf-8",
    )
    plandex_creds = plandex_dir / "fixture-user" / "fixture-org"
    plandex_creds.mkdir(parents=True, exist_ok=True)
    (plandex_creds / "creds.json").write_text(
        "plandex model credentials: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    plandex_plan = plandex_dir / "fixture-project" / "fixture-plan"
    plandex_plan.mkdir(parents=True, exist_ok=True)
    (plandex_plan / "settings-v2.json").write_text(
        "plandex plan settings: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )

    # --- chatblade: ~/.cache/chatblade + ~/.config/chatblade -------
    # Chatblade stores each named session as one YAML file under
    # ~/.cache/chatblade, and custom prompts as suffix-less files
    # under ~/.config/chatblade.
    chatblade_cache = root / ".cache" / "chatblade"
    chatblade_cache.mkdir(parents=True)
    (chatblade_cache / "chatblade-session-fixture.yaml").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    chatblade_config = root / ".config" / "chatblade"
    chatblade_config.mkdir(parents=True)
    (chatblade_config / "chatblade-prompt-fixture").write_text(
        "prompt: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )

    # --- mentat: ~/.mentat ---------------------------------------------------
    # Mentat directs users to place a .env holding OPENAI_API_KEY in
    # ~/.mentat/.env; its user config (config.yaml) sits beside it.
    mentat_dir = root / ".mentat"
    mentat_dir.mkdir(parents=True)
    (mentat_dir / ".env").write_text(
        "OPENAI_API_KEY=" + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (mentat_dir / "mentat-config-fixture.yaml").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- tgpt: ~/.config/tgpt ----------------------------------------------
    # tgpt keeps its configuration in ~/.config/tgpt; the documented
    # proxy.txt there can embed proxy credentials in its URL.
    tgpt_dir = root / ".config" / "tgpt"
    tgpt_dir.mkdir(parents=True)
    (tgpt_dir / "proxy.txt").write_text(
        "proxy: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    (tgpt_dir / "tgpt-config-fixture.json").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )

    # --- hermes: ~/.hermes ---------------------------------------------------
    # Hermes Agent keeps .env (plaintext API keys and secrets),
    # auth.json (OAuth provider credentials), config.yaml, the
    # state.db session database and gateway sessions under
    # sessions/, all inside ~/.hermes.
    hermes_dir = root / ".hermes"
    hermes_dir.mkdir(parents=True)
    (hermes_dir / ".env").write_text(
        "OPENAI_API_KEY=" + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (hermes_dir / "auth.json").write_text(
        "token: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    hermes_sessions = hermes_dir / "sessions"
    hermes_sessions.mkdir()
    (hermes_sessions / "hermes-session-fixture.jsonl").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )

    # --- anythingllm: ~/.config/anythingllm-desktop/storage -----------------
    # AnythingLLM Desktop keeps anythingllm.db (workspaces, chats and
    # saved provider API keys), the app logs under logs/ and top-level
    # settings records in its storage folder.
    anythingllm_dir = root / ".config" / "anythingllm-desktop" / "storage"
    anythingllm_dir.mkdir(parents=True)
    (anythingllm_dir / "anythingllm.db").write_text(
        "chat: " + DUMMIES["github_token_classic"] + "\n",
        encoding="utf-8",
    )
    (anythingllm_dir / "anythingllm-settings-fixture.json").write_text(
        "chat: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    anythingllm_logs = anythingllm_dir / "logs"
    anythingllm_logs.mkdir(parents=True)
    (anythingllm_logs / "anythingllm-app-fixture.log").write_text(
        'api_key = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )

    # --- amazonq: ~/.aws/amazonq ---------------------------------------------
    # The legacy Amazon Q Developer CLI keeps its conversation history
    # and OAuth tokens in db.sqlite, settings/mcp config at the top
    # level of ~/.aws/amazonq, and a shell history in .cli_bash_history.
    amazonq_dir = root / ".aws" / "amazonq"
    amazonq_dir.mkdir(parents=True)
    (amazonq_dir / "db.sqlite").write_text(
        "conversation: " + DUMMIES["slack_token"] + "\n",
        encoding="utf-8",
    )
    (amazonq_dir / ".cli_bash_history").write_text(
        "curl -H 'Authorization: Bearer " + DUMMIES["bearer_token"] + "'\n",
        encoding="utf-8",
    )
    (amazonq_dir / "mcp.json").write_text(
        '{"mcpServers": {"fixture": {"env": {"API_TOKEN": "' + DUMMIES["github_token_classic"] + '"}}}}\n',
        encoding="utf-8",
    )

    # --- shellgpt: ~/.config/shell_gpt ---------------------------------------
    # Shell GPT stores the prompted-for OpenAI API key in plaintext in
    # .sgptrc (a suffix-less name), beside top-level text records.
    shellgpt_dir = root / ".config" / "shell_gpt"
    shellgpt_dir.mkdir(parents=True)
    (shellgpt_dir / ".sgptrc").write_text(
        "OPENAI_API_KEY=" + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    (shellgpt_dir / "shellgpt-chat-fixture.jsonl").write_text(
        _jsonl_line(f"token pasted in chat {DUMMIES['slack_token']}"),
        encoding="utf-8",
    )

    # --- gptme: ~/.config/gptme + ~/.local/share/gptme ------------------------
    # gptme keeps provider API keys in the [env] section of config.toml
    # (and, per its docs, secrets in config.local.toml beside it), and
    # stores full conversation transcripts under logs/<id>/.
    gptme_config_dir = root / ".config" / "gptme"
    gptme_config_dir.mkdir(parents=True)
    (gptme_config_dir / "config.toml").write_text(
        '[env]\nOPENAI_API_KEY = "' + DUMMIES["openai_api_key"] + '"\n',
        encoding="utf-8",
    )
    (gptme_config_dir / "config.local.toml").write_text(
        '[env]\nANTHROPIC_API_KEY = "' + DUMMIES["anthropic_api_key"] + '"\n',
        encoding="utf-8",
    )
    gptme_conv_dir = root / ".local" / "share" / "gptme" / "logs" / "fixture-conversation"
    gptme_conv_dir.mkdir(parents=True)
    (gptme_conv_dir / "conversation.jsonl").write_text(
        _jsonl_line(f"token pasted in conversation {DUMMIES['github_token_classic']}"),
        encoding="utf-8",
    )

    # --- mods: ~/.config/mods + ~/.cache/mods --------------------------------
    # Mods keeps provider api-key entries in mods.yml and saves full
    # conversation message arrays as JSON under the cache tree.
    mods_config_dir = root / ".config" / "mods"
    mods_config_dir.mkdir(parents=True)
    (mods_config_dir / "mods.yml").write_text(
        "apis:\n  openai:\n    api-key: " + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    mods_conv_dir = root / ".cache" / "mods" / "conversations"
    mods_conv_dir.mkdir(parents=True)
    (mods_conv_dir / "mods-conversation-fixture.json").write_text(
        _jsonl_line(f"token pasted in conversation {DUMMIES['github_token_classic']}"),
        encoding="utf-8",
    )

    # --- fabric: ~/.config/fabric -------------------------------------------
    # Fabric keeps provider API keys in the plaintext .env file and
    # saves conversation contexts / sessions under the same directory.
    fabric_dir = root / ".config" / "fabric"
    fabric_dir.mkdir(parents=True)
    (fabric_dir / ".env").write_text(
        "OPENAI_API_KEY=" + DUMMIES["openai_api_key"] + "\n",
        encoding="utf-8",
    )
    fabric_session_dir = fabric_dir / "sessions" / "fixture-session"
    fabric_session_dir.mkdir(parents=True)
    (fabric_session_dir / "fabric-session-fixture.json").write_text(
        _jsonl_line(f"token pasted in session {DUMMIES['github_token_classic']}"),
        encoding="utf-8",
    )

    # --- kilo: ~/.local/share/kilo + ~/.config/kilo --------------------------
    # Kilo Code keeps credentials in the data directory auth.json and
    # sessions in kilo.db; the global kilo.jsonc can carry provider keys.
    kilo_data_dir = root / ".local" / "share" / "kilo"
    kilo_data_dir.mkdir(parents=True)
    (kilo_data_dir / "auth.json").write_text(
        _jsonl_line(f"api_key = {DUMMIES['openai_api_key']}"),
        encoding="utf-8",
    )
    (kilo_data_dir / "kilo.db").write_bytes(
        b"SQLite format 3\x00" + f" token {DUMMIES['github_token_classic']}".encode()
    )
    kilo_log_dir = kilo_data_dir / "log"
    kilo_log_dir.mkdir(parents=True)
    (kilo_log_dir / "kilo-fixture.log").write_text(
        _jsonl_line(f"Authorization: Bearer {DUMMIES['bearer_token']}"),
        encoding="utf-8",
    )
    kilo_storage_dir = kilo_data_dir / "storage"
    kilo_storage_dir.mkdir(parents=True)
    (kilo_storage_dir / "kilo-session-fixture.json").write_text(
        _jsonl_line(f"api_key = {DUMMIES['generic_assignment']}"),
        encoding="utf-8",
    )
    kilo_config_dir = root / ".config" / "kilo"
    kilo_config_dir.mkdir(parents=True)
    (kilo_config_dir / "kilo.jsonc").write_text(
        _jsonl_line(f"apiKey: {DUMMIES['anthropic_api_key']}"),
        encoding="utf-8",
    )

    # --- augment: ~/.augment -------------------------------------------------
    # Auggie keeps user settings (settings.json, MCP entries can carry
    # secrets) and the login session store (session.json, holds the
    # access token) at the top level of ~/.augment; saved sessions and
    # task state live in subtrees under the same directory.
    augment_dir = root / ".augment"
    augment_dir.mkdir(parents=True)
    (augment_dir / "settings.json").write_text(
        _jsonl_line(f"api_key = {DUMMIES['openai_api_key']}"),
        encoding="utf-8",
    )
    (augment_dir / "session.json").write_text(
        _jsonl_line(f"token {DUMMIES['github_token_classic']}"),
        encoding="utf-8",
    )
    augment_sessions_dir = augment_dir / "sessions"
    augment_sessions_dir.mkdir(parents=True)
    (augment_sessions_dir / "augment-session-fixture.jsonl").write_text(
        _jsonl_line(f"api_key = {DUMMIES['generic_assignment']}"),
        encoding="utf-8",
    )
    augment_tasks_dir = augment_dir / "tasks"
    augment_tasks_dir.mkdir(parents=True)
    (augment_tasks_dir / "augment-task-fixture.json").write_text(
        _jsonl_line(f"Authorization: Bearer {DUMMIES['bearer_token']}"),
        encoding="utf-8",
    )

    # --- openinterpreter: ~/.openinterpreter + legacy config ---------------
    # The current (Rust) Open Interpreter keeps Codex-style session
    # rollouts, logs and a plaintext auth.json in ~/.openinterpreter;
    # the legacy Python tool kept profiles (which can carry an inline
    # api_key) and conversations under ~/.config/open-interpreter.
    oi_dir = root / ".openinterpreter"
    oi_sessions = oi_dir / "sessions" / "2026" / "12" / "08"
    oi_sessions.mkdir(parents=True)
    (oi_sessions / "oi-session-fixture.jsonl").write_text(
        _jsonl_line(f"api_key = {DUMMIES['generic_assignment']}"),
        encoding="utf-8",
    )
    oi_log_dir = oi_dir / "log"
    oi_log_dir.mkdir(parents=True)
    (oi_log_dir / "oi-log-fixture.log").write_text(
        _jsonl_line(f"token {DUMMIES['slack_token']}"),
        encoding="utf-8",
    )
    (oi_dir / "auth.json").write_text(
        _jsonl_line(f"api_key = {DUMMIES['openai_api_key']}"),
        encoding="utf-8",
    )
    oi_profiles = root / ".config" / "open-interpreter" / "profiles"
    oi_profiles.mkdir(parents=True)
    (oi_profiles / "oi-profile-fixture.yaml").write_text(
        _jsonl_line(f"Authorization: Bearer {DUMMIES['bearer_token']}"),
        encoding="utf-8",
    )
    oi_convs = root / ".config" / "open-interpreter" / "conversations"
    oi_convs.mkdir(parents=True)
    (oi_convs / "oi-conversation-fixture.json").write_text(
        _jsonl_line(f"token {DUMMIES['github_token_classic']}"),
        encoding="utf-8",
    )

    # --- Clean control file ------------------------------------------------
    clean = codex_sessions / "rollout-clean.jsonl"
    clean.write_text(_jsonl_line("hello world, nothing to see here"), encoding="utf-8")

    return DUMMIES


# Expected (file name, pattern) pairs the scanner must report.
EXPECTED: set[tuple[str, str]] = {
    ("config.yml", "kafkactl_credential"),
    ("auth.yml", "generic_assignment"),
    ("client.yml", "generic_assignment"),
    ("cli.json", "generic_assignment"),
    ("environment.json", "generic_assignment"),
    (".megarc", "generic_assignment"),
    ("config", "bundler_source_credentials"),
    ("auth.yml", "nzbhydra_api_key"),
    ("NBSWY3DPEB3W64TDFQ", "database_connection_url"),
    ("NBSWY3DPEB3W64TDFQ", "generic_assignment"),
    ("erlang-shell-log.1", "database_connection_url"),
    ("erlang-shell-log.1", "generic_assignment"),
    ("racket-prefs.rktd", "database_connection_url"),
    ("racket-prefs.rktd", "generic_assignment"),
    (".chezscheme_history", "database_connection_url"),
    (".chezscheme_history", "generic_assignment"),
    (".nebula_history", "database_connection_url"),
    (".nebula_history", "generic_assignment"),
    ("edgeql.history", "database_connection_url"),
    ("edgeql.history", "generic_assignment"),
    (".limbo_history", "database_connection_url"),
    (".limbo_history", "generic_assignment"),
    ("gdadsl_history", "database_connection_url"),
    ("gdadsl_history", "generic_assignment"),
    (".gdasql_history", "database_connection_url"),
    (".fdbcli_history", "database_connection_url"),
    (".fdbcli_history", "generic_assignment"),
    (".rqlite_history", "database_connection_url"),
    (".rqlite_history", "generic_assignment"),
    ("client_history", "database_connection_url"),
    ("client_history", "generic_assignment"),
    (".orientdb_history", "database_connection_url"),
    (".orientdb_history", "generic_assignment"),
    (".isql_history", "database_connection_url"),
    (".isql_history", "generic_assignment"),
    (".taos_history", "database_connection_url"),
    (".taos_history", "generic_assignment"),
    ("config", "cloudmonkey_apikey"),
    ("config", "cloudmonkey_secretkey"),
    ("config", "cloudmonkey_password"),
    ("rollout-fixture.jsonl", "openai_api_key"),
    ("rollout-fixture.jsonl", "anthropic_api_key"),
    ("rollout-fixture.jsonl", "github_token_classic"),
    ("rollout-fixture.jsonl", "aws_access_key_id"),
    ("rollout-fixture.jsonl", "bearer_token"),
    ("rollout-fixture.jsonl", "generic_assignment"),
    ("fixture.sqlite", "slack_token"),
    ("fixture.sqlite-wal", "google_api_key"),
    ("fixture.sqlite-wal", "github_token_fine_grained"),
    ("auth.json", "openai_api_key"),
    ("config.yml", "flyio_token"),
    ("config.json", "anthropic_api_key"),
    ("auth.json", "generic_assignment"),
    ("auth.json", "slack_token"),
    ("opencode.db", "github_token_classic"),
    ("opencode-fixture.log", "bearer_token"),
    ("opencode-session-fixture.json", "generic_assignment"),
    ("opencode.json", "anthropic_api_key"),
    ("config.yaml", "anthropic_api_key"),
    (".env", "openai_api_key"),
    ("continue-session-fixture.json", "generic_assignment"),
    ("continue-devdata-fixture.jsonl", "bearer_token"),
    (".netrc", "wandb_api_key"),
    (".netrc", "netrc_password"),
    ("access-token", "supabase_access_token"),
    ("config.json", "netlify_access_token"),
    ("default.toml", "openai_api_key"),
    ("auth.json", "openai_api_key"),
    ("credentials.json", "pulumi_access_token"),
    ("credentials.json", "neon_api_key"),
    ("credentials.json", "posthog_api_key"),
    ("cli.toml", "generic_assignment"),
    ("linode-cli", "generic_assignment"),
    (".vultr-cli.yaml", "generic_assignment"),
    (".lakectl.yaml", "aws_access_key_id"),
    (".lakectl.yaml", "generic_assignment"),
    ("clever-tools.json", "generic_assignment"),
    (".serverlessrc", "serverless_rc_key"),
    ("config.json", "ionic_user_token"),
    (".koyeb.yaml", "generic_assignment"),
    ("context.json", "generic_assignment"),
    ("insomnia.Environment.db", "generic_assignment"),
    ("insomnia.Request.db", "generic_assignment"),
    ("rootCA-key.pem", "private_key_block"),
    ("cloud_api.conf", "generic_assignment"),
    (".astrarc", "astra_application_token"),
    ("access.json", "storj_access_grant"),
    ("hosts", "replicate_api_token"),
    ("alice", "private_key_block"),
    ("alice.key", "private_key_block"),
    ("auth.yml", "xurl_bearer_token"),
    ("session", "coder_session_token"),
    ("fixture@example.com", "generic_assignment"),
    ("profiles.yaml", "generic_assignment"),
    ("profiles.yaml", "aws_access_key_id"),
    ("profiles.yaml", "resticprofile_azure_account_key"),
    ("preferences", "generic_assignment"),
    ("preferences", "aws_access_key_id"),
    ("preferences", "gallerydl_password"),
    ("preferences", "duplicacy_cloud_key"),
    ("server.conf", "generic_assignment"),
    ("jupyter_server_config.py", "generic_assignment"),
    ("jupyter_server_config.py", "jupyter_config_token"),
    ("jupyter_server_config.py", "jupyter_config_password"),
    ("jupyter_server_config.json", "generic_assignment"),
    ("jupyter_server_config.json", "gallerydl_password"),
    ("jupyter_server_config.json", "jupyter_config_token"),
    ("jupyter_server_config.json", "jupyter_config_password"),
    ("Duplicati-server.sqlite", "aws_access_key_id"),
    ("Duplicati-server.sqlite", "duplicati_option_secret"),
    ("rustic.toml", "generic_assignment"),
    ("rustic.toml", "aws_access_key_id"),
    ("rustic.toml", "rustic_config_secret"),
    (".autorestic.yml", "generic_assignment"),
    (".autorestic.yml", "aws_access_key_id"),
    (".autorestic.yml", "autorestic_backend_key"),
    ("repository.config", "aws_access_key_id"),
    ("repository.config", "kopia_secret_access_key"),
    ("confCons.xml", "generic_assignment"),
    ("WinSCP.ini", "generic_assignment"),
    ("config.yaml", "generic_assignment"),
    ("credentials.json", "generic_assignment"),
    ("depot.yaml", "generic_assignment"),
    (".trussrc", "generic_assignment"),
    ("madonctl.yaml", "generic_assignment"),
    ("bugwarriorrc", "generic_assignment"),
    (".zuliprc", "zuliprc_api_key"),
    ("config", "onepassword_secret_key"),
    ("id.json", "solana_keypair_secret"),
    ("vast_api_key", "vastai_api_key"),
    (".vast_api_key", "vastai_api_key"),
    (".p4tickets", "perforce_ticket"),
    ("p4tickets.txt", "perforce_ticket"),
    ("remote.yaml", "generic_assignment"),
    ("oidc-token", "jwt"),
    ("refresh-token", "jwt"),
    ("refresh-family-fixture", "jwt"),
    ("config", "sanity_auth_token"),
    ("config.yaml", "digitalocean_token"),
    (".tugboat", "generic_assignment"),
    ("credentials.tfrc.json", "openai_api_key"),
    (".terraformrc", "hashicorp_tf_api_token"),
    ("credentials", "openai_api_key"),
    ("credentials", "aws_access_key_id"),
    ("credentials", "generic_assignment"),
    ("credentials", "momento_api_key_v2"),
    (".comet.config", "openai_api_key"),
    ("clearml.conf", "openai_api_key"),
    ("clearml.conf", "groq_api_key"),
    (".modal.toml", "modal_token"),
    (".opencommit", "openai_api_key"),
    (".aicommits", "openai_api_key"),
    ("howtfdoi.yaml", "anthropic_api_key"),
    ("howtfdoi-config-fixture.json", "github_token_classic"),
    ("howtfdoi-history-fixture.jsonl", "slack_token"),
    ("config.json", "openrouter_api_key"),
    ("claude-code-router.log", "bearer_token"),
    ("ccr-fixture.log", "generic_assignment"),
    ("config.json", "groq_api_key"),
    ("config.toml", "perplexity_api_key"),
    ("token", "huggingface_token"),
    ("stored_tokens", "huggingface_token"),
    ("mcp-config.json", "generic_assignment"),
    ("session-store.db", "github_token_classic"),
    ("events.jsonl", "anthropic_api_key"),
    ("copilot-process-fixture.log", "bearer_token"),
    ("kiro-session-fixture.jsonl", "anthropic_api_key"),
    ("windsurf-cascade-fixture.pb", "anthropic_api_key"),
    ("secrets.yaml", "anthropic_api_key"),
    ("config.yaml", "generic_assignment"),
    ("sessions.db", "github_token_classic"),
    ("goose-fixture.log", "bearer_token"),
    ("settings.jsonc", "generic_assignment"),
    ("secrets.json", "anthropic_api_key"),
    ("amp-thread-fixture.jsonl", "github_token_classic"),
    ("oauth_creds.json", "anthropic_api_key"),
    ("qwen-session-fixture.jsonl", "github_token_classic"),
    ("crush.json", "generic_assignment"),
    ("crushrc", "anthropic_api_key"),
    ("crush.json", "github_token_classic"),
    ("keys.json", "openai_api_key"),
    ("providers.json", "openai_api_key"),
    ("cline_mcp_settings.json", "generic_assignment"),
    ("cline-session-fixture.json", "anthropic_api_key"),
    ("config.json", "openai_api_key"),
    ("mcp.json", "slack_token"),
    ("factory-session-fixture.jsonl", "anthropic_api_key"),
    ("factory-fixture.log", "bearer_token"),
    ("config.yaml", "perplexity_api_key"),
    ("messages.md", "bearer_token"),
    ("aichat-session-fixture.yaml", "anthropic_api_key"),
    ("config.toml", "openai_api_key"),
    (".env", "anthropic_api_key"),
    ("oidc_tokens.json", "github_token_classic"),
    ("vibehistory", "bearer_token"),
    ("vibe-session-fixture.log", "slack_token"),
    ("auth.json", "anthropic_api_key"),
    ("models.json", "openai_api_key"),
    ("pi-session-fixture.jsonl", "github_token_classic"),
    ("pi-debug.log", "bearer_token"),
    ("config.toml", "slack_token"),
    ("kimi-credential-fixture.json", "anthropic_api_key"),
    ("kimi-wire-fixture.jsonl", "github_token_classic"),
    ("kimi-code.log", "bearer_token"),
    ("kimi-history-fixture.jsonl", "openai_api_key"),
    ("agent_settings.json", "anthropic_api_key"),
    ("db.sqlite", "slack_token"),
    (".cli_bash_history", "bearer_token"),
    (".sgptrc", "openai_api_key"),
    ("shellgpt-chat-fixture.jsonl", "slack_token"),
    ("config.local.toml", "anthropic_api_key"),
    ("conversation.jsonl", "github_token_classic"),
    ("mods.yml", "openai_api_key"),
    ("mods-conversation-fixture.json", "github_token_classic"),
    (".env", "openai_api_key"),
    ("fabric-session-fixture.json", "github_token_classic"),
    ("kilo.db", "github_token_classic"),
    ("kilo-fixture.log", "bearer_token"),
    ("kilo-session-fixture.json", "generic_assignment"),
    ("kilo.jsonc", "anthropic_api_key"),
    ("session.json", "github_token_classic"),
    ("augment-session-fixture.jsonl", "generic_assignment"),
    ("augment-task-fixture.json", "bearer_token"),
    ("oi-session-fixture.jsonl", "generic_assignment"),
    ("oi-log-fixture.log", "slack_token"),
    ("oi-profile-fixture.yaml", "bearer_token"),
    ("oi-conversation-fixture.json", "github_token_classic"),
    ("mcp.json", "github_token_classic"),
    ("threads.db", "slack_token"),
    ("zed-conversation-fixture.zed.json", "github_token_classic"),
    ("config.toml", "openai_api_key"),
    ("tabby-event-fixture.json", "github_token_classic"),
    ("lmstudio-settings-fixture.json", "slack_token"),
    ("lmstudio-conversation-fixture.json", "github_token_classic"),
    ("lmstudio-preset-fixture.json", "openai_api_key"),
    ("jan-settings-fixture.json", "slack_token"),
    ("jan-messages-fixture.jsonl", "github_token_classic"),
    ("jan-app-fixture.log", "openai_api_key"),
    ("roo-state-fixture.json", "slack_token"),
    ("roo-conversation-fixture.json", "github_token_classic"),
    ("roo-mcp-fixture.json", "openai_api_key"),
    ("clineext-state-fixture.json", "slack_token"),
    ("clineext-conversation-fixture.json", "github_token_classic"),
    ("clineext-mcp-fixture.json", "openai_api_key"),
    ("clineext-history-fixture.json", "bearer_token"),
    ("cherrystudio.sqlite", "github_token_classic"),
    ("cherry-settings-fixture.json", "slack_token"),
    ("cherry-agent-fixture.jsonl", "bearer_token"),
    ("cherry-app-fixture.log", "openai_api_key"),
    ("claude_desktop_config.json", "openai_api_key"),
    ("claudedesktop-settings-fixture.json", "slack_token"),
    ("claudedesktop-mcp-fixture.log", "github_token_classic"),
    ("webui.db", "github_token_classic"),
    ("openwebui-settings-fixture.json", "slack_token"),
    ("gpt4all-chat-fixture.chat", "github_token_classic"),
    ("history", "github_token_classic"),
    ("ollama-server-fixture.log", "openai_api_key"),
    ("store.db", "github_token_classic"),
    ("oterm-fixture.log", "openai_api_key"),
    ("chatbox-settings-fixture.json", "slack_token"),
    ("chatbox-fixture.log", "openai_api_key"),
    ("agent.db", "github_token_classic"),
    ("deepchat-mcp-fixture.json", "slack_token"),
    ("deepchat-session-fixture.jsonl", "openai_api_key"),
    ("secrets.json", "openai_api_key"),
    ("settings.json", "github_token_classic"),
    ("sillytavern-chat-fixture.jsonl", "slack_token"),
    ("sillytavern-backup-fixture.json", "bearer_token"),
    ("CMD_FLAGS.txt", "openai_api_key"),
    ("textgen-settings-fixture.json", "github_token_classic"),
    ("textgen-chat-fixture.json", "slack_token"),
    ("textgen-instruct-fixture.json", "bearer_token"),
    ("letta.db", "openai_api_key"),
    ("sessions.jsonl", "github_token_classic"),
    ("letta-transcript-fixture.jsonl", "slack_token"),
    ("letta-messages-fixture.jsonl", "bearer_token"),
    ("letta-provider-auth-fixture.json", "anthropic_api_key"),
    ("config.toml", "openai_api_key"),
    ("tenere.archive-0", "slack_token"),
    ("tenere.archive-1", "bearer_token"),
    (".api_configs.toml", "openai_api_key"),
    ("session-fixture.jsonl", "github_token_classic"),
    ("conversation.toml", "bearer_token"),
    ("elia.sqlite", "github_token_classic"),
    ("khoj.yml", "openai_api_key"),
    ("agents.config.json", "openai_api_key"),
    ("mcp_config.json", "openai_api_key"),
    ("credentials.toml", "github_token_classic"),
    ("nanocoder-session-fixture.json", "github_token_classic"),
    ("api_keys.json", "openai_api_key"),
    ("msty.db", "github_token_classic"),
    ("settings.json", "bearer_token"),
    ("cli.json", "github_token_classic"),
    ("database.sqlite", "openai_api_key"),
    ("database.db", "openai_api_key"),
    ("config", "openai_api_key"),
    ("config", "generic_assignment"),
    ("config", "talos_client_key"),
    ("config", "jwt"),
    (".pg_service.conf", "pgservice_password"),
    (".pgpass", "pgpass_password"),
    (".git-credentials", "git_credentials_password"),
    ("settings.xml", "maven_settings_password"),
    ("gradle.properties", "generic_assignment"),
    (".boto", "generic_assignment"),
    ("hgrc", "generic_assignment"),
    ("deadbeefcafebabe0123456789abcdef", "svn_simple_password"),
    ("auth.toml", "generic_assignment"),
    ("credentials", "git_credentials_password"),
    ("profiles.toml", "prefect_api_key"),
    (".s3cfg", "aws_access_key_id"),
    ("config.json", "aws_access_key_id"),
    (".s3cfg", "generic_assignment"),
    ("default.credential", "tencent_secret_id"),
    ("msal_token_cache.json", "jwt"),
    ("application_default_credentials.json", "google_oauth_client_secret"),
    ("oci_api_key.pem", "private_key_block"),
    ("client.ovpn", "private_key_block"),
    (".vault-token", "hashicorp_vault_token"),
    (".vault-token", "openbao_token"),
    (".pypirc", "pypi_token"),
    (".my.cnf", "generic_assignment"),
    ("credentials", "rubygems_api_token"),
    ("NuGet.Config", "nuget_api_key"),
    ("credentials.toml", "generic_assignment"),
    ("credentials.toml", "paperspace_api_key"),
    ("remotes.ndjson", "generic_assignment"),
    ("instances.ndjson", "generic_assignment"),
    (".tofurc", "hashicorp_tf_api_token"),
    ("config.json", "metaflow_service_auth_key"),
    ("airflow.cfg", "airflow_fernet_key"),
    ("auth", "convox_auth_token"),
    ("authentication.conf", "bazaar_password"),
    ("authentication.conf", "generic_assignment"),
    ("authentication.conf", "gftp_password"),
    ("authentication.conf", "profanity_password"),
    (".cvspass", "cvs_password"),
    ("config.yml", "generic_assignment"),
    ("config.toml", "stripe_secret_key"),
    (".sentryclirc", "sentry_auth_token"),
    ("auth.json", "github_token_classic"),
    ("hosts.yml", "github_token_other"),
    ("hub", "github_token_other"),
    (".wakatime.cfg", "wakatime_api_key"),
    ("jfrog-cli.conf.v6", "generic_assignment"),
    ("state.json", "generic_assignment"),
    ("aiven-credentials.json", "generic_assignment"),
    ("pub-credentials.json", "generic_assignment"),
    ("pub-tokens.json", "generic_assignment"),
    ("token", "jwt"),
    ("galaxy_token", "ansible_galaxy_token"),
    ("auth.ini", "npm_token"),
    ("config.yaml", "npm_token"),
    (".yarnrc", "npm_token"),
    (".yarnrc.yml", "npm_token"),
    ("hex.config", "hexpm_credential"),
    ("profiles.clj", "leiningen_credential"),
    ("credentials.clj", "leiningen_credential"),
    ("repl-history", "database_connection_url"),
    (".history.scilab", "database_connection_url"),
    (".history.scilab", "generic_assignment"),
    (".gremlin_groovy_history", "database_connection_url"),
    (".gremlin_groovy_history", "generic_assignment"),
    (".gap_hist", "database_connection_url"),
    (".gap_hist", "generic_assignment"),
    (".gp_history", "database_connection_url"),
    (".gp_history", "generic_assignment"),
    ("crash_history", "generic_assignment"),
    ("repl-history", "fetchmail_password"),
    ("credentials.properties", "generic_assignment"),
    ("extra.properties", "generic_assignment"),
    (".ansible.cfg", "generic_assignment"),
    ("cli.yml", "circleci_personal_api_token"),
    ("snyk.json", "snyk_config_api_token"),
    ("settings.yml", "semgrep_api_token"),
    ("guardian.yml", "semgrep_guardian_oauth_token"),
    ("ngrok.yml", "ngrok_authtoken"),
    (".doppler.yaml", "doppler_token"),
    ("access-token", "planetscale_token"),
    ("firebase-tools.json", "google_oauth_access_token"),
    ("configs", "generic_assignment"),
    ("connections.toml", "generic_assignment"),
    ("rclone.conf", "generic_assignment"),
    ("rclone.conf", "google_oauth_access_token"),
    ("config.json", "docker_registry_auth"),
    ("config.json", "regctl_registry_password"),
    ("repositories.yaml", "helm_repository_password"),
    ("repositories.yaml", "generic_assignment"),
    (".dockercfg", "docker_registry_auth"),
    (".bunfig.toml", "generic_assignment"),
    ("auth.json", "docker_registry_auth"),
    ("config.json", "generic_assignment"),
    ("config.json", "vcluster_access_key"),
    ("tokens.json", "argo_workflows_token"),
    (".zapierrc", "zapier_deploy_key"),
    ("kcadm.config", "kcadm_trustpass"),
    ("config.json", "twilio_api_key"),
    ("okta.yaml", "generic_assignment"),
    ("salesforce.json", "generic_assignment"),
    (".civo.json", "civo_api_key"),
    ("config.json", "sanity_auth_token"),
    ("prefs.json", "appwrite_session_cookie"),
    ("prefs.json", "appwrite_api_key"),
    ("config.json", "convex_access_token"),
    ("config.json", "e2b_api_key"),
    ("ocm.json", "generic_assignment"),
    (".odbc.ini", "odbc_pwd"),
    (".passwd-s3fs", "s3fs_secret_access_key"),
    ("refresh_token", "onedrive_refresh_token"),
    ("cachix.dhall", "generic_assignment"),
    ("cachix.dhall", "cachix_signing_key"),
    ("pipecatcloud.toml", "generic_assignment"),
    (".dogrc", "datadog_api_key"),
    ("config.yml", "gitea_tea_token"),
    ("bk.yaml", "buildkite_api_token"),
    ("config.yml", "travis_config_access_token"),
    (".flyrc", "jwt"),
    ("config", "sourcehut_access_token"),
    ("config.json", "elastic_cloud_api_key"),
    ("temporal.yaml", "temporal_api_key"),
    ("secrets.yaml", "pinecone_api_key"),
    (".b2_account_info", "b2_application_key"),
    (".transifexrc", "generic_assignment"),
    (".credentials", "generic_assignment"),
    ("config.json", "cloudfoundry_refresh_token"),
    ("config.json", "pachyderm_session_token"),
    ("newrelic-cli.json", "new_relic_user_api_key"),
    ("config.toml", "gitlab_runner_token"),
    ("credentials.json", "slack_configuration_access_token"),
    ("config.yml", "launchdarkly_access_token"),
    ("credentials", "xata_api_key"),
    ("config.yml", "hubspot_personal_access_key"),
    ("cqlshrc", "generic_assignment"),
    ("config.xml", "clickhouse_password"),
    ("keys.txt", "age_secret_key"),
    (".wgetrc", "generic_assignment"),
    (".msmtprc", "msmtp_password"),
    (".fetchmailrc", "fetchmail_password"),
    (".mailrc", "mailrc_password"),
    ("config.yaml", "clash_proxy_password"),
    ("passwords.xml", "kodi_source_password"),
    (".condarc", "condarc_channel_secret"),
    ("nix.conf", "nix_access_token"),
    ("pip.conf", "pip_index_password"),
    (".cdsapirc", "cdsapi_key"),
    (".jenkins.toml", "generic_assignment"),
    (".sem.yaml", "generic_assignment"),
    ("ca.key", "private_key_block"),
    ("client.key", "private_key_block"),
    (".twarc", "generic_assignment"),
    ("f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687", "jwt"),
    ("f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687", "generic_assignment"),
    (".ecmwfapirc", "ecmwfapi_key"),
    (".twurlrc", "twurl_credential"),
    (".twurlrc", "generic_assignment"),
    (".harlequin.toml", "harlequin_password"),
    (".harlequin.toml", "generic_assignment"),
    ("config", "pgcli_dsn_password"),
    ("config", "database_connection_url"),
    ("sq.yml", "sq_dsn_password"),
    ("sq.yml", "database_connection_url"),
    ("config.yaml", "usql_dsn_password"),
    ("config.yaml", "database_connection_url"),
    ("config.toml", "meli_server_password"),
    ("config.toml", "generic_assignment"),
    ("config.yaml", "gandi_api_key"),
    ("config", "calcurse_caldav_password"),
    (".davmail.properties", "davmail_password"),
    (".cfconfig", "generic_assignment"),
    (".cfconfig", "nzbhydra_api_key"),
    ("infisical-config.json", "infisical_vault_passphrase"),
    ("config.json", "upbound_session_token"),
    ("accounts.json", "generic_assignment"),
    ("auth", "generic_assignment"),
    ("auth", "homeassistant_auth_token"),
    ("user.json", "generic_assignment"),
    (".twitch-cli.env", "twitch_cli_secret"),
    ("default_wallet", "electrum_xprv"),
    ("default_wallet", "electrum_seed"),
    (".twitch-cli.env", "generic_assignment"),
    ("pimsync.conf", "pimsync_password"),
    ("pimsync.conf", "msmtp_password"),
    ("pimsync.conf", "mpop_password"),
    ("pimsync.conf", "fetchmail_password"),
    ("pimsync.conf", "sitecopy_password"),
    ("credentials.json", "ncspot_auth_data"),
    ("config", "nicotine_password"),
    ("libera", "catgirl_password"),
    ("senpai.scfg", "senpai_password"),
    ("accountrc", "sylpheed_password"),
    (".slrnrc", "slrn_password"),
    (".newsauth", "tin_password"),
    ("servers.xml", "pan_password"),
    ("bip.conf", "bip_password"),
    ("bip.conf", "irssi_password"),
    ("bip.conf", "generic_assignment"),
    ("servers.xml", "maven_settings_password"),
    ("servers.xml", "clickhouse_password"),
    ("servers.xml", "pidgin_password"),
    ("senpai.scfg", "msmtp_password"),
    ("senpai.scfg", "mpop_password"),
    ("senpai.scfg", "fetchmail_password"),
    ("senpai.scfg", "sitecopy_password"),
    (".myclirc", "mycli_dsn_password"),
    (".myclirc", "database_connection_url"),
    ("config", "ytdlp_password"),
    ("config", "fetchmail_password"),
    ("rc", "cmus_passwd"),
    ("rc", "generic_assignment"),
    ("session.json", "httpie_session_authorization"),
    ("named.json", "xh_session_authorization"),
    ("named.json", "xh_session_cookie"),
    ("named.json", "xh_session_auth"),
    ("fixture-tunnel.json", "cloudflared_tunnel_secret"),
    ("fixture.remmina", "remmina_password"),
    ("credentials-config.json", "dbeaver_credential_store"),
    ("data-sources.json", "dbeaver_save_password"),
    ("config.toml", "sentinelhub_client_secret"),
    ("mpd.conf", "mpd_password"),
    ("config", "ncmpc_password"),
    ("config", "ncmpcpp_mpd_password"),
    ("config", "pianobar_password"),
    ("config", "vdirsyncer_password"),
    (".curlrc", "curlrc_password"),
    (".taskrc", "taskd_credentials_key"),
    ("poezio.cfg", "poezio_password"),
    (".fdm.conf", "fdm_password"),
    (".fdm.conf", "fetchmail_password"),
    ("config.json", "sublime_music_plaintext_secret"),
    ("mopidy.conf", "mopidy_password"),
    ("mongosh_repl_history", "database_connection_url"),
    (".dbshell", "database_connection_url"),
    (".flink-sql-history", "generic_assignment"),
    (".impalahistory", "generic_assignment"),
    (".jboss-cli-history", "generic_assignment"),
    (".sh_history", "generic_assignment"),
    (".cbq_history", "fetchmail_password"),
    (".rabbitmqadmin.conf", "generic_assignment"),
    (".pythonhist", "database_connection_url"),
    (".pythonhist", "generic_assignment"),
    ("history", "bearer_token"),
    ("history", "database_connection_url"),
    (".python_history", "database_connection_url"),
    (".python_history", "generic_assignment"),
    (".node_repl_history", "database_connection_url"),
    (".node_repl_history", "generic_assignment"),
    (".bun_repl_history", "database_connection_url"),
    (".bun_repl_history", "generic_assignment"),
    ("deno_history.txt", "database_connection_url"),
    ("deno_history.txt", "generic_assignment"),
    ("pry_history", "database_connection_url"),
    ("pry_history", "generic_assignment"),
    (".pry_history", "database_connection_url"),
    (".pry_history", "generic_assignment"),
    (".gambit_history", "database_connection_url"),
    (".gambit_history", "generic_assignment"),
    (".hilbish-history", "database_connection_url"),
    (".hilbish-history", "generic_assignment"),
    ("osh_history", "database_connection_url"),
    ("osh_history", "generic_assignment"),
    ("history", "database_connection_url"),
    ("history", "generic_assignment"),
    (".basexhistory", "database_connection_url"),
    (".basexhistory", "generic_assignment"),
    ("rakudo-history", "database_connection_url"),
    ("rakudo-history", "generic_assignment"),
    (".vcli-history", "database_connection_url"),
    (".vcli-history", "generic_assignment"),
    (".bb_repl_history", "database_connection_url"),
    (".bb_repl_history", "generic_assignment"),
    ("rl_history", "lftp_password"),
    ("rl_history", "generic_assignment"),
    (".sqsh_history", "database_connection_url"),
    (".sqsh_history", "generic_assignment"),
    (".bendsql_history", "database_connection_url"),
    (".bendsql_history", "generic_assignment"),
    (".yash_history", "database_connection_url"),
    (".yash_history", "generic_assignment"),
    (".gfsh.history", "database_connection_url"),
    (".gfsh.history", "generic_assignment"),
    (".typedb_admin_history", "database_connection_url"),
    (".typedb_admin_history", "generic_assignment"),
    (".csvq_history", "database_connection_url"),
    (".csvq_history", "generic_assignment"),
    (".yacas_history", "database_connection_url"),
    (".yacas_history", "generic_assignment"),
    ("qalc.history", "database_connection_url"),
    ("qalc.history", "generic_assignment"),
    (".csi_history", "database_connection_url"),
    (".csi_history", "generic_assignment"),
    (".gosh_history", "database_connection_url"),
    (".gosh_history", "generic_assignment"),
    (".hy-history", "database_connection_url"),
    (".hy-history", "generic_assignment"),
    ("history.m2", "database_connection_url"),
    ("history.m2", "generic_assignment"),
    (".ksql-history", "database_connection_url"),
    (".ksql-history", "generic_assignment"),
    (".pig_history", "database_connection_url"),
    (".pig_history", "generic_assignment"),
    (".singularhistory", "database_connection_url"),
    (".singularhistory", "generic_assignment"),
    ("history", "database_connection_url"),
    ("history", "generic_assignment"),
    ("sqlite_history", "database_connection_url"),
    ("sqlite_history", "generic_assignment"),
    (".sqlite_history", "database_connection_url"),
    (".sqlite_history", "generic_assignment"),
    ("fish_history", "database_connection_url"),
    ("fish_history", "openai_api_key"),
    ("history.txt", "database_connection_url"),
    ("history.txt", "generic_assignment"),
    (".abs_history", "database_connection_url"),
    (".abs_history", "generic_assignment"),
    (".coffee_history", "database_connection_url"),
    (".coffee_history", "generic_assignment"),
    ("csharp.history", "database_connection_url"),
    ("csharp.history", "generic_assignment"),
    (".libsql_history", "database_connection_url"),
    (".libsql_history", "generic_assignment"),
    (".micropython.history", "database_connection_url"),
    (".micropython.history", "generic_assignment"),
    (".gforth-history", "database_connection_url"),
    (".gforth-history", "generic_assignment"),
    (".root_hist", "database_connection_url"),
    (".root_hist", "generic_assignment"),
    ("history.nim", "database_connection_url"),
    ("history.nim", "generic_assignment"),
    (".jjs.history", "database_connection_url"),
    (".jjs.history", "generic_assignment"),
    (".lumo_history", "database_connection_url"),
    (".viro_history", "database_connection_url"),
    (".viro_history", "generic_assignment"),
    (".qjs_history", "database_connection_url"),
    (".qjs_history", "generic_assignment"),
    (".gsql_history", "database_connection_url"),
    (".gsql_history", "generic_assignment"),
    (".ts_node_repl_history", "database_connection_url"),
    (".ts_node_repl_history", "generic_assignment"),
    (".ybsql_history", "database_connection_url"),
    (".ybsql_history", "generic_assignment"),
    (".lua_history", "database_connection_url"),
    (".lua_history", "generic_assignment"),
    (".cryptol_history", "database_connection_url"),
    (".cryptol_history", "generic_assignment"),
    ("psci_history", "database_connection_url"),
    ("psci_history", "generic_assignment"),
    (".nickel_history", "database_connection_url"),
    (".nickel_history", "generic_assignment"),
    (".fennel_history", "database_connection_url"),
    (".fennel_history", "openai_api_key"),
    (".cri_history", "database_connection_url"),
    (".cri_history", "generic_assignment"),
    ("qjs_history", "database_connection_url"),
    ("qjs_history", "generic_assignment"),
    ("shell_history.txt", "database_connection_url"),
    ("shell_history.txt", "generic_assignment"),
    (".lesshst", "database_connection_url"),
    (".lesshst", "generic_assignment"),
    (".viminfo", "database_connection_url"),
    (".viminfo", "generic_assignment"),
    ("history.sqlite3", "database_connection_url"),
    ("history.sqlite3", "generic_assignment"),
    ("db.bolt", "database_connection_url"),
    ("db.bolt", "generic_assignment"),
    (".history", "database_connection_url"),
    (".history", "generic_assignment"),
    (".ash_history", "database_connection_url"),
    (".ash_history", "generic_assignment"),
    (".planck_history", "database_connection_url"),
    (".planck_history", "generic_assignment"),
    (".bash_history", "database_connection_url"),
    (".bash_history", "generic_assignment"),
    (".zsh_history", "database_connection_url"),
    (".zsh_history", "generic_assignment"),
    ("xonsh-fixture0000.json", "database_connection_url"),
    ("xonsh-fixture0000.json", "generic_assignment"),
    ("xonsh-history.sqlite", "database_connection_url"),
    ("xonsh-history.sqlite", "generic_assignment"),
    ("ConsoleHost_history.txt", "database_connection_url"),
    ("ConsoleHost_history.txt", "generic_assignment"),
    ("history.sqlite", "database_connection_url"),
    ("history.sqlite", "generic_assignment"),
    (".gdb_history", "database_connection_url"),
    (".gdb_history", "generic_assignment"),
    ("lldb-history", "database_connection_url"),
    ("lldb-history", "generic_assignment"),
    ("history", "database_connection_url"),
    ("history", "generic_assignment"),
    ("psysh_history", "database_connection_url"),
    ("psysh_history", "generic_assignment"),
    ("history.db", "database_connection_url"),
    ("history.db", "generic_assignment"),
    (".octave_hist", "database_connection_url"),
    (".octave_hist", "generic_assignment"),
    ("ghci_history", "database_connection_url"),
    ("ghci_history", "generic_assignment"),
    ("groovysh.history", "database_connection_url"),
    ("groovysh.history", "generic_assignment"),
    ("groovysh_history", "database_connection_url"),
    ("groovysh_history", "generic_assignment"),
    (".php_history", "database_connection_url"),
    (".php_history", "generic_assignment"),
    (".Rhistory", "database_connection_url"),
    (".Rhistory", "generic_assignment"),
    (".radian_history", "database_connection_url"),
    (".radian_history", "generic_assignment"),
    (".croissant_history", "database_connection_url"),
    (".croissant_history", "generic_assignment"),
    (".croissant_debugger_history", "database_connection_url"),
    (".history_quagga", "fetchmail_password"),
    (".history_frr", "fetchmail_password"),
    (".jhistory", "database_connection_url"),
    (".jhistory", "generic_assignment"),
    (".ansible-console_history", "database_connection_url"),
    (".ansible-console_history", "generic_assignment"),
    ("repl_history.jl", "database_connection_url"),
    ("repl_history.jl", "generic_assignment"),
    (".irb_history", "database_connection_url"),
    (".irb_history", "generic_assignment"),
    (".psql_history", "database_connection_url"),
    (".murex_history", "database_connection_url"),
    (".murex_history", "generic_assignment"),
    (".murex_history", "pgpass_password"),
    (".murex.history", "database_connection_url"),
    (".murex.history", "generic_assignment"),
    (".murex.history", "pgpass_password"),
    (".ysqlsh_history", "database_connection_url"),
    (".ysqlsh_history", "fetchmail_password"),
    (".rediscli_history", "rediscli_auth_password"),
    (".iredis_history", "rediscli_auth_password"),
    (".valkeycli_history", "rediscli_auth_password"),
    (".arangosh.history", "arangosh_users_password"),
    ("config.yml", "generic_assignment"),
    (".duckdb_history", "database_connection_url"),
    (".mysql_history", "mysql_identified_by"),
    (".mariadb_history", "mysql_identified_by"),
    (".clickhouse-client-history", "mysql_identified_by"),
    (".vsql_history", "mysql_identified_by"),
    (".cockroachsql_history", "cqlsh_with_password"),
    (".influx_history", "cqlsh_with_password"),
    (".influx_history", "fetchmail_password"),
    (".cockroachsql_history", "fetchmail_password"),
    (".trino_history", "generic_assignment"),
    (".presto_history", "generic_assignment"),
    (".kotlin_history", "generic_assignment"),
    (".kotlin_history", "database_connection_url"),
    (".scala_history", "generic_assignment"),
    (".dotty_history", "generic_assignment"),
    (".scala_history_jline3", "generic_assignment"),
    (".clj_history", "fetchmail_password"),
    (".utop-history", "generic_assignment"),
    (".guile_history", "fetchmail_password"),
    ("history", "fetchmail_password"),
    (".hivehistory", "generic_assignment"),
    (".iotdb_history-123456789-6667-987654321", "generic_assignment"),
    (".mapiclient_history_sql", "fetchmail_password"),
    (".mycli-history", "mysql_identified_by"),
    (".usql_history", "database_connection_url"),
    (".usql_history", "fetchmail_password"),
    ("utop-history", "generic_assignment"),
    ("history.sql", "mysql_identified_by"),
    ("cqlsh_history", "cqlsh_with_password"),
    ("cqlsh_history", "generic_assignment"),
    ("history", "beeline_connect_password"),
    ("history", "sqlline_connect_password"),
    (".impalarc", "impala_ldap_password_cmd"),
    (".cypher_shell_history", "cypher_shell_set_password"),
    (".cypher_shell_history", "fetchmail_password"),
    ("config", "snowsql_password"),
    ("history", "snowsql_user_password"),
    ("history", "generic_assignment"),
    ("isqlCmdHistory.log", "generic_assignment"),
    (".tclsh-history", "fetchmail_password"),
    ("xmaxima_history", "generic_assignment"),
    ("gnuplot_history", "generic_assignment"),
    (".gnuplot_history", "generic_assignment"),
    (".xmaxima_history", "generic_assignment"),
    ("spotifyd.conf", "spotifyd_password"),
    (".authinfo", "authinfo_password"),
    ("one_auth", "opennebula_auth_secret"),
    (".muttrc", "mutt_password"),
    ("neomuttrc", "neomutt_pass"),
    (".neomuttrc", "neomutt_pass"),
    ("neomuttrc", "mutt_password"),
    (".neomuttrc", "mutt_password"),
    (".offlineimaprc", "offlineimap_password"),
    (".mbsyncrc", "mbsync_password"),
    (".mpoprc", "mpop_password"),
    ("getmailrc", "generic_assignment"),
    ("accounts.xml", "pidgin_password"),
    ("irc.conf", "weechat_password"),
    ("config", "irssi_password"),
    ("servlist.conf", "hexchat_password"),
    ("sitemanager.xml", "filezilla_password"),
    ("bookmarks", "lftp_password"),
    ("mcabberrc", "mcabber_password"),
    ("accounts", "profanity_password"),
    ("accounts.xml", "psi_password"),
    ("znc.conf", "znc_password_hash"),
    (".sitecopyrc", "sitecopy_password"),
    ("secrets", "davfs2_password"),
    ("auth", "deluge_password"),
    ("sabnzbd.ini", "sabnzbd_api_key"),
    (".nzbget", "nzbget_password"),
    ("config.xml", "sonarr_api_key"),
    ("config.xml", "radarr_api_key"),
    ("config.xml", "lidarr_api_key"),
    ("config.xml", "prowlarr_api_key"),
    ("config.xml", "readarr_api_key"),
    ("config.xml", "whisparr_api_key"),
    ("settings.conf", "couchpotato_api_key"),
    ("config.json", "listenarr_api_key"),
    ("settings.json", "jellyseerr_api_key"),
    ("config.json", "gallerydl_password"),
    ("config", "newsboat_password"),
    ("settings.json", "overseerr_api_key"),
    ("appsettings.json", "kavita_token_key"),
    (".edgerc", "akamai_edgerc_secret"),
    ("config.json", "toot_access_token"),
    ("accounts.toml", "generic_assignment"),
    ("accounts.toml", "convex_access_token"),
    ("user.json", "legendary_token"),
    ("bitcoin.conf", "bitcoin_rpcpassword"),
    ("veil.conf", "bitcoin_rpcpassword"),
    ("bunnycoin.conf", "bitcoin_rpcpassword"),
    ("fluttercoin.conf", "bitcoin_rpcpassword"),
    ("franko.conf", "bitcoin_rpcpassword"),
    ("sibcoin.conf", "bitcoin_rpcpassword"),
    ("hempcoin.conf", "bitcoin_rpcpassword"),
    ("gentarium.conf", "bitcoin_rpcpassword"),
    ("photoncoin.conf", "bitcoin_rpcpassword"),
    ("Dopecoin.conf", "bitcoin_rpcpassword"),
    ("magi.conf", "bitcoin_rpcpassword"),
    ("bitmark.conf", "bitcoin_rpcpassword"),
    ("btcprivate.conf", "bitcoin_rpcpassword"),
    ("karmacoin.conf", "bitcoin_rpcpassword"),
    ("Capricoin.conf", "bitcoin_rpcpassword"),
    ("catcoin.conf", "bitcoin_rpcpassword"),
    ("parkbyte.conf", "bitcoin_rpcpassword"),
    ("clam.conf", "bitcoin_rpcpassword"),
    ("netcoin.conf", "bitcoin_rpcpassword"),
    ("litecoin.conf", "bitcoin_rpcpassword"),
    ("dogecoin.conf", "bitcoin_rpcpassword"),
    ("zcash.conf", "bitcoin_rpcpassword"),
    ("namecoin.conf", "bitcoin_rpcpassword"),
    ("dash.conf", "bitcoin_rpcpassword"),
    ("peercoin.conf", "bitcoin_rpcpassword"),
    ("vertcoin.conf", "bitcoin_rpcpassword"),
    ("feathercoin.conf", "bitcoin_rpcpassword"),
    ("digibyte.conf", "bitcoin_rpcpassword"),
    ("raven.conf", "bitcoin_rpcpassword"),
    ("monacoin.conf", "bitcoin_rpcpassword"),
    ("groestlcoin.conf", "bitcoin_rpcpassword"),
    ("viacoin.conf", "bitcoin_rpcpassword"),
    ("reddcoin.conf", "bitcoin_rpcpassword"),
    ("pivx.conf", "bitcoin_rpcpassword"),
    ("syscoin.conf", "bitcoin_rpcpassword"),
    ("firo.conf", "bitcoin_rpcpassword"),
    ("navcoin.conf", "bitcoin_rpcpassword"),
    ("qtum.conf", "bitcoin_rpcpassword"),
    ("blackmore.conf", "bitcoin_rpcpassword"),
    ("particl.conf", "bitcoin_rpcpassword"),
    ("bitcoingold.conf", "bitcoin_rpcpassword"),
    ("crown.conf", "bitcoin_rpcpassword"),
    ("komodo.conf", "bitcoin_rpcpassword"),
    ("VERGE.conf", "bitcoin_rpcpassword"),
    ("blackcoin.conf", "bitcoin_rpcpassword"),
    ("zen.conf", "bitcoin_rpcpassword"),
    ("terracoin.conf", "bitcoin_rpcpassword"),
    ("primecoin.conf", "bitcoin_rpcpassword"),
    ("neblio.conf", "bitcoin_rpcpassword"),
    ("gridcoinresearch.conf", "bitcoin_rpcpassword"),
    ("MintCoin.conf", "bitcoin_rpcpassword"),
    ("novacoin.conf", "bitcoin_rpcpassword"),
    ("PotCoin.conf", "bitcoin_rpcpassword"),
    ("emercoin.conf", "bitcoin_rpcpassword"),
    ("einsteinium.conf", "bitcoin_rpcpassword"),
    ("myriadcoin.conf", "bitcoin_rpcpassword"),
    ("denarius.conf", "bitcoin_rpcpassword"),
    ("megacoin.conf", "bitcoin_rpcpassword"),
    ("freicoin.conf", "bitcoin_rpcpassword"),
    ("bitcore.conf", "bitcoin_rpcpassword"),
    ("gamecredits.conf", "bitcoin_rpcpassword"),
    ("slimcoin.conf", "bitcoin_rpcpassword"),
    ("unobtanium.conf", "bitcoin_rpcpassword"),
    ("anoncoin.conf", "bitcoin_rpcpassword"),
    ("smartcash.conf", "bitcoin_rpcpassword"),
    ("garlicoin.conf", "bitcoin_rpcpassword"),
    ("ixcoin.conf", "bitcoin_rpcpassword"),
    ("BottleCaps.conf", "bitcoin_rpcpassword"),
    ("earthcoin.conf", "bitcoin_rpcpassword"),
    ("infinitecoin.conf", "bitcoin_rpcpassword"),
    ("solarcoin.conf", "bitcoin_rpcpassword"),
    ("Orbitcoin.conf", "bitcoin_rpcpassword"),
    ("devcoin.conf", "bitcoin_rpcpassword"),
    ("goldcoin.conf", "bitcoin_rpcpassword"),
    ("htmlcoin.conf", "bitcoin_rpcpassword"),
    ("CannabisCoin.conf", "bitcoin_rpcpassword"),
    ("fujicoin.conf", "bitcoin_rpcpassword"),
    ("rubycoin.conf", "bitcoin_rpcpassword"),
    ("Mooncoin.conf", "bitcoin_rpcpassword"),
    ("argentum.conf", "bitcoin_rpcpassword"),
    ("trezarcoin.conf", "bitcoin_rpcpassword"),
    ("gobyte.conf", "bitcoin_rpcpassword"),
    ("riecoin.conf", "bitcoin_rpcpassword"),
    ("luckycoin.conf", "bitcoin_rpcpassword"),
    ("CryptoBullion.conf", "bitcoin_rpcpassword"),
    ("dimecoin.conf", "bitcoin_rpcpassword"),
    ("digitalcoin.conf", "bitcoin_rpcpassword"),
    ("sexcoin.conf", "bitcoin_rpcpassword"),
    ("bbqcoin.conf", "bitcoin_rpcpassword"),
    ("42.conf", "bitcoin_rpcpassword"),
    ("chaincoin.conf", "bitcoin_rpcpassword"),
    ("wagerr.conf", "bitcoin_rpcpassword"),
    ("raptoreum.conf", "bitcoin_rpcpassword"),
    ("huntercoin.conf", "bitcoin_rpcpassword"),
    ("quarkcoin.conf", "bitcoin_rpcpassword"),
    ("bitzeny.conf", "bitcoin_rpcpassword"),
    ("neoscoin.conf", "bitcoin_rpcpassword"),
    ("bitcoinz.conf", "bitcoin_rpcpassword"),
    ("evergreencoin.conf", "bitcoin_rpcpassword"),
    ("smileycoin.conf", "bitcoin_rpcpassword"),
    ("Kobocoin.conf", "bitcoin_rpcpassword"),
    ("zclassic.conf", "bitcoin_rpcpassword"),
    ("zeitcoin.conf", "bitcoin_rpcpassword"),
    ("okcash.conf", "bitcoin_rpcpassword"),
    ("bulwark.conf", "bitcoin_rpcpassword"),
    ("spreadcoin.conf", "bitcoin_rpcpassword"),
    ("stratis.conf", "bitcoin_rpcpassword"),
    ("koto.conf", "bitcoin_rpcpassword"),
    ("Whitecoin.conf", "bitcoin_rpcpassword"),
    ("TagCoin.conf", "bitcoin_rpcpassword"),
    ("phore.conf", "bitcoin_rpcpassword"),
    ("casinocoin.conf", "bitcoin_rpcpassword"),
    ("Electra.conf", "bitcoin_rpcpassword"),
    ("snowgem.conf", "bitcoin_rpcpassword"),
    ("mincoin.conf", "bitcoin_rpcpassword"),
    ("pesetacoin.conf", "bitcoin_rpcpassword"),
    ("straks.conf", "bitcoin_rpcpassword"),
    ("neutron.conf", "bitcoin_rpcpassword"),
    ("vivo.conf", "bitcoin_rpcpassword"),
    ("gulden.conf", "bitcoin_rpcpassword"),
    ("litecoincash.conf", "bitcoin_rpcpassword"),
    ("shadowcoin.conf", "bitcoin_rpcpassword"),
    ("Truckcoin.conf", "bitcoin_rpcpassword"),
    ("worldcoin.conf", "bitcoin_rpcpassword"),
    ("skeincoin.conf", "bitcoin_rpcpassword"),
    ("faircoin.conf", "bitcoin_rpcpassword"),
    ("ColossusXT.conf", "bitcoin_rpcpassword"),
    ("sugarchain.conf", "bitcoin_rpcpassword"),
    ("innova.conf", "bitcoin_rpcpassword"),
    ("zelcash.conf", "bitcoin_rpcpassword"),
    ("bitcoinplus.conf", "bitcoin_rpcpassword"),
    ("biblepay.conf", "bitcoin_rpcpassword"),
    ("vericoin.conf", "bitcoin_rpcpassword"),
    ("dnotes.conf", "bitcoin_rpcpassword"),
    ("eMark.conf", "bitcoin_rpcpassword"),
    ("dcrd.conf", "dcrd_rpcpass"),
    ("NyanCoin.conf", "bitcoin_rpcpassword"),
    ("fastcoin.conf", "bitcoin_rpcpassword"),
    ("pinkcoin.conf", "bitcoin_rpcpassword"),
    ("mazacoin.conf", "bitcoin_rpcpassword"),
    ("maxcoin.conf", "bitcoin_rpcpassword"),
    ("CloakCoin.conf", "bitcoin_rpcpassword"),
    ("yacoin.conf", "bitcoin_rpcpassword"),
    ("phoenixcoin.conf", "bitcoin_rpcpassword"),
    ("HoboNickels.conf", "bitcoin_rpcpassword"),
    ("auroracoin.conf", "bitcoin_rpcpassword"),
    ("zetacoin.conf", "bitcoin_rpcpassword"),
    ("florincoin.conf", "bitcoin_rpcpassword"),
    ("curecoin.conf", "bitcoin_rpcpassword"),
    ("blocknet.conf", "bitcoin_rpcpassword"),
    ("config.yaml", "borgmatic_passphrase"),
    ("service.json", "obs_stream_key"),
    ("config.json", "signal_db_key"),
    ("config.toml", "himalaya_passwd"),
    ("accounts.conf", "aerc_url_password"),
    ("application.yml", "generic_assignment"),
    ("glances.conf", "generic_assignment"),
    ("notifiarr.conf", "notifiarr_api_key"),
    ("config.toml", "autobrr_session_secret"),
    ("nzbhydra.yml", "nzbhydra_api_key"),
    ("navidrome.toml", "navidrome_lastfm_secret"),
    ("Preferences.xml", "plex_token"),
    ("config.ini", "medusa_api_key"),
    ("config.ini", "sickchill_api_key"),
    ("config.ini", "headphones_api_key"),
    ("config.ini", "lazylibrarian_api_key"),
    ("config.ini", "mylar3_api_key"),
    ("config.ini", "tautulli_api_key"),
    ("config.yaml", "bazarr_api_key"),
    ("config.xml", "syncthing_api_key"),
    ("ServerConfig.json", "generic_assignment"),
    ("settings.json", "transmission_rpc_password"),
    ("qBittorrent.conf", "qbittorrent_password_hash"),
    ("aria2.conf", "generic_assignment"),
    ("bookmarks", "gftp_password"),
    ("bookmarks", "ncftp_password"),
    (".weexrc", "generic_assignment"),
    ("weexrc", "generic_assignment"),
    ("passwd", "w3m_password"),
    ("input_history.jsonl", "database_connection_url"),
    ("input_history.jsonl", "generic_assignment"),
    ("rpk.yaml", "generic_assignment"),
    (".syft.yaml", "generic_assignment"),
    (".grype.yaml", "generic_assignment"),
    ("bookmarks", "fetchmail_password"),
    ("bookmarks", "mpop_password"),
    ("bookmarks", "msmtp_password"),
    ("bookmarks", "sitecopy_password"),
    ("history", "lftp_password"),
    ("quasselclient.conf", "quassel_password"),
    ("config.json", "jwt"),
    (".ovh.conf", "ovh_application_secret"),
    ("credentials.yml", "infracost_api_key"),
    (".lacework.toml", "lacework_api_secret"),
    ("config.yaml", "grafana_service_account_token"),
    ("config", "ipfs_privkey"),
    ("alice.toml", "stellar_secret_key"),
    ("cli.yaml", "render_cli_token"),
    ("cli2.json", "rancher_access_key"),
    ("cli2.json", "rancher_secret_key"),
    (".contentfulrc.json", "contentful_personal_access_token"),
    ("profiles.yml", "generic_assignment"),
    (".databrickscfg", "databricks_token"),
    ("settings.json", "jwt"),
    (".npmrc", "npm_token"),
    ("clouds.yaml", "generic_assignment"),
    ("credentials.ini", "generic_assignment"),
    (".ossutilconfig", "generic_assignment"),
    ("auth_config.yaml", "generic_assignment"),
    ("default.toml", "akeyless_access_key"),
    ("upctl.yaml", "generic_assignment"),
    ("exoscale.toml", "generic_assignment"),
    ("n8n.log", "bearer_token"),
    ("flows_cred.json", "openai_api_key"),
    ("opencode.json", "openai_api_key"),
    ("settings.json", "groq_api_key"),
    ("mcp_servers.json", "openai_api_key"),
    ("kaggle.json", "openai_api_key"),
    ("access_token", "groq_api_key"),
    ("config.json", "perplexity_api_key"),
    ("sessions.sqlite", "openai_api_key"),
    ("memory.sqlite", "groq_api_key"),
    ("settings.js", "openai_api_key"),
    (".config.runtime.json", "bearer_token"),
    ("langflow.log", "bearer_token"),
    ("flowise.log", "bearer_token"),
    ("khoj-conversation-logs-fixture.json", "github_token_classic"),
    (".env", "openai_api_key"),
    ("parllama-chat-fixture.json", "github_token_classic"),
    ("chatgptcli-thread-fixture.json", "github_token_classic"),
    ("auth_token", "github_token_classic"),
    ("mel-conversation-fixture.json", "slack_token"),
    ("mel-drive-fixture.json", "bearer_token"),
    ("yottacode-session-fixture.json", "slack_token"),
    ("yottacode-auth-fixture.json", "anthropic_api_key"),
    ("yottacode-subagent-fixture.jsonl", "bearer_token"),
    ("iflow-session-fixture.jsonl", "slack_token"),
    ("iflow-settings-fixture.json", "anthropic_api_key"),
    ("iflow-acp-fixture.json", "bearer_token"),
    ("qoder-session-fixture.jsonl", "slack_token"),
    ("qoder-settings-fixture.json", "anthropic_api_key"),
    ("qoder-state-fixture.json", "bearer_token"),
    ("state.vscdb", "slack_token"),
    ("state.vscdb", "bearer_token"),
    ("mcp.json", "openai_api_key"),
    ("state.vscdb", "openai_api_key"),
    ("codebuddy-session-fixture.jsonl", "slack_token"),
    ("codebuddy-settings-fixture.json", "anthropic_api_key"),
    ("codebuddy-log-fixture.log", "bearer_token"),
    ("anixcode-auth-fixture.json", "anthropic_api_key"),
    ("anixcode-settings-fixture.json", "bearer_token"),
    ("anixcode-sessions-fixture.db", "slack_token"),
    ("shellix-config-fixture.json", "openrouter_api_key"),
    ("k8sgpt-config-fixture.yaml", "openai_api_key"),
    (".k8sgpt.yaml", "anthropic_api_key"),
    ("state.vscdb", "github_token_classic"),
    ("index.sqlite", "github_token_classic"),
    ("chatblade-session-fixture.yaml", "github_token_classic"),
    ("mentat-config-fixture.yaml", "github_token_classic"),
    ("proxy.txt", "slack_token"),
    ("tgpt-config-fixture.json", "github_token_classic"),
    ("hermes-session-fixture.jsonl", "slack_token"),
    ("chatblade-prompt-fixture", "slack_token"),
    ("chatgptcli-cache-fixture.json", "slack_token"),
    ("elia-fixture.jsonl", "slack_token"),
    ("localdocs_v1.db", "slack_token"),
    ("log.txt", "openai_api_key"),
    ("audit.log", "openai_api_key"),
    ("kiloext-state-fixture.json", "slack_token"),
    ("kiloext-conversation-fixture.json", "github_token_classic"),
    ("kiloext-mcp-fixture.json", "openai_api_key"),
    ("openhands-conversation-fixture.jsonl", "github_token_classic"),
    ("settings.json", "openai_api_key"),
    ("aichat-rag-fixture.yaml", "github_token_classic"),
    ("sessions.db", "slack_token"),
    ("logs.db", "github_token_classic"),
    ("windsurf-memory-fixture.md", "github_token_classic"),
    ("mcp_config.json", "generic_assignment"),
    ("mcp.json", "generic_assignment"),
    ("session-fixture.jsonl", "anthropic_api_key"),
    ("session-fixture.jsonl", "generic_assignment"),
    ("rollout-prefixed.jsonl", "generic_assignment"),
    ("session-fixture.json", "generic_assignment"),
    ("codex-tui-fixture.log", "slack_token"),
    ("codex-snapshot-fixture.sh", "generic_assignment"),
    ("state-fixture.jsonl", "anthropic_api_key"),
    ("claude-snapshot-fixture.sh", "bearer_token"),
    (".claude.json.backup.1234567890", "generic_assignment"),
    ("settings.json.bak-20261119-0423", "generic_assignment"),
    (".credentials.json.tmp.a1b2c3d4", "generic_assignment"),
    (".claude.json", "generic_assignment"),
    ("session-env-fixture.sh", "generic_assignment"),
    ("state-verdicts-fixture.json", "generic_assignment"),
    ("telemetry-fixture.json", "anthropic_api_key"),
    ("history-fixture.json", "google_api_key"),
    ("settings.json.bak", "generic_assignment"),
    ("projects.json.a1b2c3d4.tmp", "generic_assignment"),
    ("conversation-fixture.db", "slack_token"),
    ("antigravity-oauth-token", "google_api_key"),
    ("history.jsonl", "anthropic_api_key"),
    ("cli-fixture.log", "bearer_token"),
    ("task-fixture.md", "generic_assignment"),
    ("conversation_summaries.db", "github_token_classic"),
    ("grok-session-fixture.jsonl", "github_token_classic"),
    ("auth.json", "anthropic_api_key"),
    ("unified.jsonl", "slack_token"),
    ("memtrace-fixture.jsonl", "aws_access_key_id"),
    ("worktrees.db", "github_token_fine_grained"),
    ("config.toml", "generic_assignment"),
    ("memory_state.sqlite", "openai_api_key"),
    ("cursor-transcript-fixture.jsonl", "openai_api_key"),
    ("mcp-auth.json", "slack_token"),
    ("cursor-chat-fixture.jsonl", "github_token_classic"),
    ("state.vscdb", "bearer_token"),
    ("cli-config.json", "generic_assignment"),
    ("auth.json", "slack_token"),
    ("claude-mem.db", "github_token_classic"),
    ("settings.json", "anthropic_api_key"),
    ("settings.json", "generic_assignment"),
    ("claude-mem-fixture.log", "bearer_token"),
    ("chroma.sqlite3", "aws_access_key_id"),
    ("session_end-fixture.json", "generic_assignment"),
    ("owner-prompts-fixture.md", "openai_api_key"),
    ("history.db", "github_token_fine_grained"),
    ("config.json", "generic_assignment"),
    ("mcp-log-fixture.jsonl", "anthropic_api_key"),
    ("rollout-fixture.jsonl", "huggingface_token"),
    ("rollout-fixture.jsonl", "github_token_other"),
    ("rollout-fixture.jsonl", "npm_token"),
    ("rollout-fixture.jsonl", "stripe_secret_key"),
    ("rollout-fixture.jsonl", "stripe_webhook_secret"),
    ("rollout-fixture.jsonl", "sendgrid_api_key"),
    ("rollout-fixture.jsonl", "pypi_token"),
    ("rollout-fixture.jsonl", "groq_api_key"),
    ("rollout-fixture.jsonl", "perplexity_api_key"),
    ("rollout-fixture.jsonl", "replicate_api_token"),
    ("rollout-fixture.jsonl", "resend_api_key"),
    ("rollout-fixture.jsonl", "linear_api_key"),
    ("rollout-fixture.jsonl", "notion_integration_token"),
    ("rollout-fixture.jsonl", "twilio_api_key"),
    ("rollout-fixture.jsonl", "discord_webhook_url"),
    ("rollout-fixture.jsonl", "slack_webhook_url"),
    ("rollout-fixture.jsonl", "telegram_bot_token"),
    ("rollout-fixture.jsonl", "nats_nkey_seed"),
    ("rollout-fixture.jsonl", "database_connection_url"),
    ("rollout-fixture.jsonl", "shopify_access_token"),
    ("rollout-fixture.jsonl", "digitalocean_token"),
    ("rollout-fixture.jsonl", "grafana_service_account_token"),
    ("rollout-fixture.jsonl", "hashicorp_vault_token"),
    ("rollout-fixture.jsonl", "sentry_auth_token"),
    ("rollout-fixture.jsonl", "doppler_token"),
    ("rollout-fixture.jsonl", "planetscale_token"),
    ("rollout-fixture.jsonl", "square_token"),
    ("rollout-fixture.jsonl", "tailscale_token"),
    ("rollout-fixture.jsonl", "supabase_access_token"),
    ("rollout-fixture.jsonl", "langsmith_api_key"),
    ("rollout-fixture.jsonl", "figma_personal_access_token"),
    ("rollout-fixture.jsonl", "pinecone_api_key"),
    ("rollout-fixture.jsonl", "posthog_api_key"),
    ("rollout-fixture.jsonl", "new_relic_user_api_key"),
    ("rollout-fixture.jsonl", "databricks_token"),
    ("rollout-fixture.jsonl", "render_api_key"),
    ("rollout-fixture.jsonl", "atlassian_api_token"),
    ("rollout-fixture.jsonl", "airtable_personal_access_token"),
    ("rollout-fixture.jsonl", "buildkite_api_token"),
    ("rollout-fixture.jsonl", "sourcegraph_access_token"),
    ("src-config.json", "sourcegraph_access_token"),
    ("data.json", "jwt"),
    ("data.json", "generic_assignment"),
    ("data.json", "convex_access_token"),
    ("auth-session.json", "jwt"),
    ("auth-session.json", "generic_assignment"),
    ("auth-session.json", "pachyderm_session_token"),
    ("auth-session.json", "gallerydl_password"),
    ("sui.keystore", "sui_keystore_secret"),
    ("config.yaml", "aptos_private_key_secret"),
    ("fixture.testnet.json", "near_private_key_secret"),
    ("flow.json", "flow_private_key_secret"),
    ("fixture.pk", "avalanche_private_key_secret"),
    ("secret_keys", "tezos_secret_key_secret"),
    ("MF2XI2BNNJ3XILLQOJUXMYLUMU", "lotus_private_key_secret"),
    ("src-config.json", "generic_assignment"),
    ("src-config.json", "convex_access_token"),
    ("rollout-fixture.jsonl", "openrouter_api_key"),
    ("rollout-fixture.jsonl", "tavily_api_key"),
    ("rollout-fixture.jsonl", "firecrawl_api_key"),
    ("rollout-fixture.jsonl", "postman_api_key"),
    ("rollout-fixture.jsonl", "brevo_api_key"),
    ("rollout-fixture.jsonl", "mailchimp_api_key"),
    ("rollout-fixture.jsonl", "hubspot_private_app_token"),
    ("rollout-fixture.jsonl", "sonar_token"),
    ("rollout-fixture.jsonl", "onepassword_service_account_token"),
    ("rollout-fixture.jsonl", "contentful_personal_access_token"),
    ("rollout-fixture.jsonl", "docker_hub_access_token"),
    ("rollout-fixture.jsonl", "slack_app_level_token"),
    ("rollout-fixture.jsonl", "gitlab_runner_token"),
    ("rollout-fixture.jsonl", "deno_deploy_token"),
    ("rollout-fixture.jsonl", "netlify_access_token"),
    ("rollout-fixture.jsonl", "e2b_api_key"),
    ("rollout-fixture.jsonl", "prefect_api_key"),
    ("rollout-fixture.jsonl", "pulumi_access_token"),
    ("rollout-fixture.jsonl", "apify_api_token"),
    ("rollout-fixture.jsonl", "jina_api_key"),
    ("rollout-fixture.jsonl", "flyio_token"),
    ("rollout-fixture.jsonl", "honeycomb_ingest_key"),
    ("rollout-fixture.jsonl", "circleci_personal_api_token"),
    ("rollout-fixture.jsonl", "infisical_service_token"),
    ("rollout-fixture.jsonl", "axiom_token"),
    ("rollout-fixture.jsonl", "langfuse_secret_key"),
    ("rollout-fixture.jsonl", "neon_api_key"),
    ("rollout-fixture.jsonl", "browserbase_api_key"),
    ("rollout-fixture.jsonl", "mailgun_api_key"),
    ("rollout-fixture.jsonl", "fauna_secret"),
    ("rollout-fixture.jsonl", "age_secret_key"),
    ("rollout-fixture.jsonl", "discord_bot_token"),
    ("rollout-fixture.jsonl", "dynatrace_api_token"),
    ("rollout-fixture.jsonl", "shippo_api_token"),
    ("rollout-fixture.jsonl", "dropbox_short_lived_token"),
    ("rollout-fixture.jsonl", "typeform_api_token"),
    ("rollout-fixture.jsonl", "statsig_server_secret_key"),
    ("rollout-fixture.jsonl", "gitlab_deploy_token"),
    ("rollout-fixture.jsonl", "flutterwave_secret_key"),
    ("rollout-fixture.jsonl", "elevenlabs_api_key"),
    ("rollout-fixture.jsonl", "gitbook_api_token"),
    ("rollout-fixture.jsonl", "inngest_signing_key"),
    ("rollout-fixture.jsonl", "easypost_api_token"),
    ("rollout-fixture.jsonl", "asana_personal_access_token"),
    ("rollout-fixture.jsonl", "bitbucket_token"),
    ("rollout-fixture.jsonl", "duffel_api_token"),
    ("rollout-fixture.jsonl", "alibaba_access_key_id"),
    ("rollout-fixture.jsonl", "tencent_secret_id"),
    ("rollout-fixture.jsonl", "heroku_api_key_v2"),
    ("rollout-fixture.jsonl", "xata_api_key"),
    ("rollout-fixture.jsonl", "readme_api_key"),
    ("rollout-fixture.jsonl", "frameio_api_token"),
    ("rollout-fixture.jsonl", "cerebras_api_key"),
    ("rollout-fixture.jsonl", "mapbox_secret_token"),
    ("rollout-fixture.jsonl", "mailersend_api_token"),
    ("rollout-fixture.jsonl", "octopus_deploy_api_key"),
    ("rollout-fixture.jsonl", "rubygems_api_token"),
    ("rollout-fixture.jsonl", "clojars_api_token"),
    ("rollout-fixture.jsonl", "scalingo_api_token"),
    ("rollout-fixture.jsonl", "razorpay_key_id"),
    ("rollout-fixture.jsonl", "paddle_api_key"),
    ("rollout-fixture.jsonl", "stytch_secret"),
    ("rollout-fixture.jsonl", "liveblocks_secret_key"),
    ("rollout-fixture.jsonl", "gocardless_api_token"),
    ("rollout-fixture.jsonl", "artifactory_api_key"),
    ("rollout-fixture.jsonl", "launchdarkly_access_token"),
    ("rollout-fixture.jsonl", "samsara_api_token"),
    ("rollout-fixture.jsonl", "grafana_cloud_api_token"),
    ("rollout-fixture.jsonl", "gitlab_scoped_access_token"),
    ("rollout-fixture.jsonl", "planetscale_password"),
    ("rollout-fixture.jsonl", "supabase_secret_key"),
    ("rollout-fixture.jsonl", "infracost_api_token"),
    ("rollout-fixture.jsonl", "hashicorp_tf_api_token"),
    ("rollout-fixture.jsonl", "unkey_root_key"),
    ("rollout-fixture.jsonl", "polar_access_token"),
    ("rollout-fixture.jsonl", "defined_networking_api_token"),
    ("rollout-fixture.jsonl", "adafruit_io_key"),
    ("rollout-fixture.jsonl", "triggerdev_secret_key"),
    ("rollout-fixture.jsonl", "dub_api_key"),
    ("rollout-fixture.jsonl", "nuget_api_key"),
    ("rollout-fixture.jsonl", "checkout_sandbox_secret_key"),
    ("rollout-fixture.jsonl", "clickup_personal_token"),
    ("rollout-fixture.jsonl", "ghost_admin_api_key"),
    ("rollout-fixture.jsonl", "braintree_access_token"),
    ("rollout-fixture.jsonl", "facebook_access_token"),
    ("rollout-fixture.jsonl", "google_oauth_access_token"),
    ("rollout-fixture.jsonl", "fireworks_api_key"),
    ("rollout-fixture.jsonl", "huggingface_org_token"),
    ("rollout-fixture.jsonl", "okta_access_token"),
    ("rollout-fixture.jsonl", "adobe_client_secret"),
    ("rollout-fixture.jsonl", "microsoft_teams_webhook_url"),
    ("rollout-fixture.jsonl", "google_oauth_client_secret"),
    ("rollout-fixture.jsonl", "slack_configuration_access_token"),
    ("rollout-fixture.jsonl", "slack_configuration_refresh_token"),
    ("rollout-fixture.jsonl", "woocommerce_consumer_key"),
    ("rollout-fixture.jsonl", "woocommerce_consumer_secret"),
    ("rollout-fixture.jsonl", "voyage_api_key"),
    ("rollout-fixture.jsonl", "cloudinary_url"),
    ("rollout-fixture.jsonl", "gitlab_oauth_application_secret"),
    ("rollout-fixture.jsonl", "gitlab_ci_build_token"),
    ("rollout-fixture.jsonl", "nylas_api_key"),
    ("rollout-fixture.jsonl", "riot_games_api_key"),
    ("rollout-fixture.jsonl", "pubnub_secret_key"),
    ("rollout-fixture.jsonl", "deepl_api_free_key"),
    ("rollout-fixture.jsonl", "harness_api_token"),
    ("rollout-fixture.jsonl", "gitlab_feed_token"),
    ("rollout-fixture.jsonl", "wandb_api_key"),
    ("rollout-fixture.jsonl", "intercom_access_token"),
    ("rollout-fixture.jsonl", "fastmail_api_token"),
    ("rollout-fixture.jsonl", "scaleway_secret_key"),
    ("rollout-fixture.jsonl", "cloudflare_api_token"),
    ("rollout-fixture.jsonl", "upstash_qstash_signing_key"),
    ("rollout-fixture.jsonl", "hetzner_cloud_api_token"),
    ("rollout-fixture.jsonl", "datadog_api_key"),
    ("rollout-fixture.jsonl", "rapidapi_access_token"),
    ("rollout-fixture.jsonl", "sendbird_access_token"),
    ("rollout-fixture.jsonl", "linode_api_token"),
    ("rollout-fixture.jsonl", "ngrok_authtoken"),
    ("rollout-fixture.jsonl", "snyk_api_token"),
    ("rollout-fixture.jsonl", "codecov_access_token"),
    ("rollout-fixture.jsonl", "opsgenie_api_key"),
    ("rollout-fixture.jsonl", "toggl_api_token"),
    ("rollout-fixture.jsonl", "gitlab_incoming_mail_token"),
    ("rollout-fixture.jsonl", "cohere_api_token"),
    ("rollout-fixture.jsonl", "fastly_api_token"),
    ("rollout-fixture.jsonl", "zendesk_api_token"),
    ("rollout-fixture.jsonl", "pagerduty_api_token"),
    ("rollout-fixture.jsonl", "algolia_api_key"),
    ("rollout-fixture.jsonl", "klaviyo_private_api_key"),
    ("rollout-fixture.jsonl", "braze_api_key"),
    ("rollout-fixture.jsonl", "etsy_access_token"),
    ("rollout-fixture.jsonl", "mattermost_access_token"),
    ("rollout-fixture.jsonl", "imagekit_private_key"),
    ("rollout-fixture.jsonl", "postmark_api_token"),
    ("rollout-fixture.jsonl", "ably_api_key"),
    ("rollout-fixture.jsonl", "lob_api_key"),
    ("rollout-fixture.jsonl", "finnhub_access_token"),
    ("rollout-fixture.jsonl", "twitch_api_token"),
    ("rollout-fixture.jsonl", "messagebird_access_key"),
    ("rollout-fixture.jsonl", "flickr_access_token"),
    ("rollout-fixture.jsonl", "meraki_api_key"),
    ("rollout-fixture.jsonl", "wakatime_api_key"),
    ("rollout-fixture.jsonl", "coinbase_access_token"),
    ("rollout-fixture.jsonl", "gitter_access_token"),
    ("rollout-fixture.jsonl", "confluent_secret_key"),
    ("rollout-fixture.jsonl", "new_relic_browser_api_token"),
    ("rollout-fixture.jsonl", "bitwarden_access_token"),
    ("rollout-fixture.jsonl", "jenkins_api_token"),
    ("rollout-fixture.jsonl", "kraken_access_token"),
    ("rollout-fixture.jsonl", "sumologic_access_token"),
    ("rollout-fixture.jsonl", "onesignal_api_key"),
    ("rollout-fixture.jsonl", "sidekiq_sensitive_url"),
    ("rollout-fixture.jsonl", "clickhouse_cloud_secret_key"),
    ("rollout-fixture.jsonl", "maxmind_license_key"),
    ("rollout-fixture.jsonl", "plaid_secret_key"),
    ("rollout-fixture.jsonl", "travisci_access_token"),
    ("rollout-fixture.jsonl", "intra42_client_secret"),
    ("rollout-fixture.jsonl", "finicity_api_token"),
    ("rollout-fixture.jsonl", "authress_access_key"),
    ("rollout-fixture.jsonl", "droneci_access_token"),
    ("rollout-fixture.jsonl", "openshift_user_token"),
    ("rollout-fixture.jsonl", "azure_ad_client_secret"),
    ("rollout-fixture.jsonl", "linkedin_client_secret"),
    ("rollout-fixture.jsonl", "facebook_app_secret"),
    ("rollout-fixture.jsonl", "beamer_api_token"),
    ("rollout-fixture.jsonl", "yandex_api_key"),
    ("rollout-fixture.jsonl", "digitalocean_refresh_token"),
    ("rollout-fixture.jsonl", "artifactory_reference_token"),
    ("rollout-fixture.jsonl", "trello_access_token"),
    ("rollout-fixture.jsonl", "squarespace_access_token"),
    ("rollout-fixture.jsonl", "jfrog_api_key"),
    ("rollout-fixture.jsonl", "kucoin_access_token"),
    ("rollout-fixture.jsonl", "freshbooks_access_token"),
    ("rollout-fixture.jsonl", "kucoin_secret_key"),
    ("rollout-fixture.jsonl", "bittrex_access_token"),
    ("rollout-fixture.jsonl", "looker_client_secret"),
    ("rollout-fixture.jsonl", "dropbox_long_lived_token"),
    ("rollout-fixture.jsonl", "bitbucket_client_secret"),
    ("rollout-fixture.jsonl", "twitter_api_secret"),
    ("rollout-fixture.jsonl", "contentful_delivery_api_token"),
    ("rollout-fixture.jsonl", "discord_client_secret"),
    ("rollout-fixture.jsonl", "cloudflare_global_api_key"),
    ("rollout-fixture.jsonl", "asana_client_secret"),
    ("rollout-fixture.jsonl", "alibaba_secret_key"),
    ("rollout-fixture.jsonl", "cloudflare_origin_ca_key"),
    ("rollout-fixture.jsonl", "new_relic_insert_key"),
    ("rollout-fixture.jsonl", "onepassword_secret_key"),
    ("rollout-fixture.jsonl", "adafruit_api_key"),
    ("rollout-fixture.jsonl", "heroku_api_key"),
    ("rollout-fixture.jsonl", "linear_client_secret"),
    ("rollout-fixture.jsonl", "bugsnag_api_key"),
    ("rollout-fixture.jsonl", "rollbar_access_token"),
    ("rollout-fixture.jsonl", "gitlab_pipeline_trigger_token"),
    ("rollout-fixture.jsonl", "jfrog_identity_token"),
    ("rollout-fixture.jsonl", "gitlab_kubernetes_agent_token"),
    ("rollout-fixture.jsonl", "settlemint_application_access_token"),
    ("rollout-fixture.jsonl", "gitlab_session_cookie"),
    ("rollout-fixture.jsonl", "settlemint_personal_access_token"),
    ("rollout-fixture.jsonl", "gitlab_feature_flag_client_token"),
    ("rollout-fixture.jsonl", "settlemint_service_access_token"),
    ("rollout-fixture.jsonl", "aws_bedrock_long_lived_api_key"),
    ("rollout-fixture.jsonl", "gitlab_runner_registration_token"),
    ("rollout-fixture.jsonl", "plaid_api_token"),
    ("rollout-fixture.jsonl", "sumologic_access_id"),
    ("rollout-fixture.jsonl", "aws_bedrock_short_lived_api_key"),
    ("rollout-fixture.jsonl", "mailgun_signing_key"),
    ("rollout-fixture.jsonl", "iterable_api_key"),
    ("rollout-fixture.jsonl", "alchemy_api_key"),
    ("rollout-fixture.jsonl", "finicity_client_secret"),
    ("rollout-fixture.jsonl", "twitter_access_token"),
    ("rollout-fixture.jsonl", "vercel_access_token"),
    ("rollout-fixture.jsonl", "railway_api_token"),
    ("rollout-fixture.jsonl", "webflow_api_token"),
    ("rollout-fixture.jsonl", "todoist_api_token"),
    ("rollout-fixture.jsonl", "privateai_api_token"),
    ("rollout-fixture.jsonl", "nytimes_access_token"),
    ("rollout-fixture.jsonl", "twitter_bearer_token"),
    ("rollout-fixture.jsonl", "facebook_page_access_token"),
    ("grok-session-fixture.jsonl", "xai_api_key"),
    ("rollout-fixture.jsonl", "jwt"),
    ("rollout-fixture.jsonl", "private_key_block"),
    ("apps-fixture.json", "gitlab_token"),
    ("server-info-fixture.json", "jwt"),
    ("server-info-fixture.json", "bearer_token"),
}
