# cmd-guard

Claude Code `PreToolUse` hook 的本地「命令审核器」：在 auto mode 下替代不可用的
server-side classifier（本机 Claude 经 CC Switch 15721 走非 Claude 上游模型，无法返回
`safeguard_results`）。

判定采用 **规则层为主 + 可选小模型复核** 两层结构：

1. **规则层**：用自写的 shell 词法拆分器把命令拆成若干段（`;`、`&&`、`||`、`|`、`$(...)`、
   反引号、进程替换、`sh -c` / `eval`、重定向、`sudo/env/xargs/timeout/...` 包裹），逐段匹配内置规则与
   `policy.toml` 自定义规则。**任意一段 deny → 整条 deny（一票否决）**；所有段 allow → 整条 allow；
   否则未决。
2. **小模型复核**（`defaults.llm_review = true` 且配置了 `[llm].base_url`）：只把规则未决的命令
   连同 `cwd` 发给模型，要求返回 `{"decision":"allow|ask|deny","reason":"..."}`。超时 / 异常 /
   输出不合法 → 走默认策略。模型**不能**翻规则 deny 的案；模型返回 deny 反而有效。
3. **默认策略**：`defaults.decision`（默认 `ask`，可配 `deny`）。任何解析失败 / 策略错误 /
   内部异常都走 fail-safe，最差退化为 `ask`，**绝不默认放行**。

不引入 tokio（单次 hook 是短生命周期同步调用），依赖只有：
`serde`、`serde_json`、`regex`、`toml`、`ureq`（blocking，带 rustls TLS）。
**仓库中不包含任何密钥**；LLM key 只从环境变量读取。

---

## 目录结构

```
Cargo.toml
Cargo.lock            # 依赖版本已锁定（适配 rustc 1.78）
policy.toml           # 用户可改的策略与自定义规则
.env.example          # LLM key 环境变量示例（不含真实密钥）
src/
  main.rs             # 入口：调用 cli::run
  lib.rs              # 库接口：evaluate() 三级判定、HookEvent 解析、Verdict
  cli.rs              # 子命令：hook（默认）/ test / lint / stats / last / help / version
  decision.rs         # Allow / Deny / Ask、Source、hookSpecificOutput 序列化
  lexer.rs            # shell 命令结构化拆分（禁止整串正则硬切）
  rules/mod.rs        # policy 模型/加载、匹配引擎、lint
  rules/bash.rs       # 内置 Bash deny / allow 规则集
  llm.rs              # 可选小模型复核（ureq 同步 HTTP，OpenAI/Anthropic 兼容）
  audit.rs            # JSONL 审计日志（按 UTC 日期轮转、敏感打码、写失败不阻塞）
tests/
  lexer.rs            # 词法拆分与嵌套/重定向/包裹器
  rules.rs            # 危险 / 安全 / 组合 / 失败样本
  policy.rs           # policy 加载、自定义规则、禁用规则、lint
  llm.rs              # 可注入 stub + 本地 mock HTTP server（离线，不访问外网）
  audit.rs            # 时间换算、打码、读写轮转
  hook_cli.rs         # 二进制端到端：hook 协议、fail-safe、审计、子命令
```

---

## 构建与测试

要求 `rustc/cargo >= 1.78`（本机实测 1.78.0，`~/.cargo/bin` 已加入 PATH）。

```sh
cargo build --release
cargo test
```

### 工具链 / 依赖锁版本说明

rustc 1.78 不支持 `edition2024` 的 crate，因此 `Cargo.lock` 锁定了以下兼容版本
（未升级工具链）：

- `toml = "=0.8.19"`，`toml_edit = 0.22.22`，`indexmap = 2.7.1`（更新的 `indexmap 2.15` 要求 edition2024）
- `ureq = "=2.10.1"`（`default-features = false, features = ["tls"]`）
- `url = 2.5.0`，`idna = 0.5.0`（更新的 `idna 1.x` 拉入 edition2024 / rustc 1.83 的 `utf8_iter`）
- `zeroize = 1.8.1`（更新版本要求 edition2024），`idna_adapter = 1.0.0`
- `serde 1.0.x`、`serde_json 1.0.x`、`regex 1.x`、`rustls 0.23.x` 等在 1.78 下可编译

如果以后升级到 Rust 1.85+，可以移除这些精确锁定并用新版依赖重新生成 `Cargo.lock`。

---

## Hook 输入与输出

### 输入

从 stdin 读取 Claude Code `PreToolUse` 事件 JSON（未知字段忽略）：

```json
{
  "hook_event_name": "PreToolUse",
  "tool_name": "Bash",
  "tool_input": {"command": "ls -la"},
  "cwd": "/path/to/project",
  "permission_mode": "auto",
  "session_id": "...",
  "tool_use_id": "..."
}
```

### 输出

**stdout 只输出一行 JSON**，不打印其它内容：

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow|deny|ask","permissionDecisionReason":"..."}}
```

- `tool_name != "Bash"`：stdout 为空（不输出 decision，让 Claude Code 正常权限流程接管）。
- 退出码恒为 0；错误信息只走 stdout 的 `ask` 结论和 stderr（审计写失败的提示）。
- 畸形输入（非 JSON、缺少 `tool_name`、缺少 `tool_input.command`、`command` 不是字符串）：
  输出 fail-safe 的默认结论（`ask` 或配置的 `deny`），不 panic、不放行。

### 调用方式

无子命令等价于 `cmd-guard hook`（从 stdin 读 hook 事件）：

```sh
cmd-guard hook  < event.json
cmd-guard       < event.json
```

---

## 子命令

```
cmd-guard [hook]                                       # stdin → hookSpecificOutput JSON
cmd-guard test '<命令>' [--cwd path] [--json] [--llm]  # 离线测试判定；--llm 才走模型复核
cmd-guard lint [--json]                                # 检查 policy（冲突、正则、配置）
cmd-guard stats [--days N] [--dir D] [--json]          # 审计日志统计
cmd-guard last [N] [--dir D] [--json]                  # 最近 N 条审计记录
cmd-guard help | version
```

全局选项：`--policy <path>`（也可用环境变量 `CMD_GUARD_POLICY`）。

`test` 默认**离线**：即使 `policy.toml` 里开了 `llm_review` 且配置了 `base_url`，也不会发请求，
规则未决时直接显示默认策略结果；加 `--llm` 才会真正走小模型复核。

示例：

```sh
$ cmd-guard test 'rm -rf /'
decision: deny
source:   rule
rule:     deny.rm_rf_root
reason:   递归删除根目录 /: rm ... /
...
$ cmd-guard test 'echo hi && rm -rf ~'
decision: deny
source:   rule
rule:     deny.rm_rf_home
...
$ cmd-guard test 'ls -la && git status'
decision: allow
source:   rule
rule:     allow.readonly,allow.git_readonly
...
$ cmd-guard test 'npm install'
decision: ask
source:   default
rule:     -
reason:   规则未决（未覆盖或含副作用）: npm install；... 走默认策略（ask）
```

---

## policy.toml

查找顺序：

1. `--policy <path>`
2. 环境变量 `CMD_GUARD_POLICY`
3. `~/.config/cmd-guard/policy.toml`
4. 可执行文件同目录的 `policy.toml`
5. 当前目录的 `policy.toml`
6. 以上都不存在 → 内置默认（`decision=ask`, `llm_review=true`, `base_url=""` 即不联网）

显式指定的文件不存在或解析失败：hook 走 fail-safe（默认结论 + `source=failsafe`），
`test` / `lint` 打印错误并返回非 0。

```toml
[defaults]
decision = "ask"      # 只能是 "ask" 或 "deny"；写成 "allow" 会被 lint 报错且运行时退化为 ask
llm_review = true     # 规则未决时是否调小模型复核
bash_only = true      # true 时只处理 tool_name == "Bash"；非 Bash 静默
                      # false 时对带 command 的其它 tool 也按 Bash 处理（一般保持 true）

[deny]
patterns = [
  { id = "custom.no_npm_publish", pattern = "\\bnpm\\s+publish\\b", reason = "禁止发布包" },
]
disabled = []         # 禁用的内置 deny 规则 id

[allow]
patterns = [
  { id = "custom.allow_make_test", pattern = "^make\\s+test$", reason = "允许测试" },
]
disabled = []         # 禁用的内置 allow 规则 id

[llm]
base_url = "http://127.0.0.1:15721/v1"
model = "deepseek-v4.1-flash-eco-1214"
api_key_env = ""                        # 本机 15721 网关免鉴权，留空不发任何鉴权头；
                                        # 如需鉴权改成环境变量名（密钥只从环境变量读取）
timeout_ms = 5000
api_style = "anthropic"                 # "openai"（/v1/chat/completions）或 "anthropic"（/v1/messages）
max_tokens = 1024
effort = "low"                          # Anthropic 风格推理强度："" / low / medium / high / xhigh
disable_thinking = true                 # Anthropic 风格发送 "thinking": {"type": "disabled"}（默认 false）

[audit]
dir = ""              # 留空用 ~/.orca/cmd-guard
enabled = true
```

说明：

- `[llm].effort` 只能是 `""`（不发送）、`low`、`medium`、`high`、`xhigh`；其它值由 `lint`
  报 error。`openai` 风格忽略该字段（仅 warning 提示）。
- `[llm].disable_thinking` 为 `true` 时，Anthropic 风格请求体额外发送
  `"thinking": {"type": "disabled"}`（可与 `effort` 并存）；`false`（默认，兼容旧 policy）时不发送。
  OpenAI 风格忽略该字段。
- 自定义 `deny` 正则作用于整条命令和各拆分段；**deny 永远优先**，自定义 `allow` 不能放行
  deny 命中的命令。
- `disabled` 里列出的内置规则 id 会被跳过（见下方规则表）。
- 自定义正则非法时，运行期整体 fail-safe（默认结论，绝不 allow）。
- `lint` 检查：TOML/枚举合法性、正则合法性、同 section 内重复 id、allow/deny 同 id 或同
  pattern、allow pattern 与 deny pattern 互相匹配、allow pattern 命中已知危险样本、deny
  pattern 命中已知只读样本（warning）、`disabled` 未知 id（warning）、`[llm]` 配置问题等。

```sh
cmd-guard lint
cmd-guard lint --json
```

---

## 内置 Bash 规则

### deny（一票否决）

| 规则 id | 覆盖内容 |
| --- | --- |
| `deny.rm_rf_root` | `rm -r/-R` 递归删除 `/`、`/*`、`/etc`、`/usr`、`/bin`、`/System`、`/Users`、`/var` 等系统目录或 `dir/*`；`--no-preserve-root` |
| `deny.rm_rf_home` | 递归删除 `~`、`~/`、`~/*`、`$HOME`、`${HOME}`、实际 `$HOME` 目录 |
| `deny.rm_rf_dot` | 递归删除 `.`、`..`、`./`、`../` |
| `deny.dd_dev` | `dd of=/dev/...`（`/dev/null` 等安全设备除外） |
| `deny.mkfs` | `mkfs*`（`mkfs.ext4` 等） |
| `deny.wipefs` | `wipefs` |
| `deny.sensitive_write` | 写/改/删/复制 `~/.ssh`、`~/.aws`、`~/.gnupg`、`id_rsa/id_ed25519/id_ecdsa/id_dsa`、`.env`（`.env.example/.sample/.template` 除外）、`.netrc`、`.git-credentials`、`/etc/passwd|shadow|sudoers`；覆盖重定向 `>`/`>>`/`&>` 以及 `tee/cp/mv/rm/sed -i/chmod/chown/touch/truncate/mkdir/ln/curl -o/wget -O` 等 |
| `deny.write_block_device` | 写重定向或命令目标指向 `/dev/sd*`、`/dev/disk*`、`/dev/nvme*`、`/dev/rdisk*` 等块设备 |
| `deny.token_exfil` | 网络工具（curl/wget/nc/ssh/scp/rsync...）同时出现密钥变量（`$*_TOKEN`、`$*_SECRET`、`$*_API_KEY` 等）、令牌字面量（`sk-`、`ghp_`、`Bearer ...`）、敏感文件路径，或敏感数据经管道发送到网络工具 |
| `deny.git_push_force_main` | `git push -f/--force/--force-with-lease/+refspec` 指向 `main` / `master`（含 `HEAD:main`、`refs/heads/main`）；无 refspec 时读取 cwd 的 `.git/HEAD` 判断当前分支 |
| `deny.chmod_recursive_root` | `chmod -R` 作用于 `/`、系统目录或主目录 |
| `deny.chown_recursive_root` | `chown/chgrp -R` 作用于 `/`、系统目录或主目录 |
| `deny.fork_bomb` | 递归自我管道后台函数（`:(){ :|:& };:` 等） |
| `deny.curl_pipe_sh` | `curl/wget ... \| sh/bash/zsh/python/...`（含 `\| sudo sh`、`\| tee f \| sh`）；`bash -c "$(curl ...)"`、`eval "$(curl ...)"`、`bash <(curl ...)`、`source <(wget ...)` |
| `deny.system_shutdown` | `shutdown`、`reboot`、`halt`、`poweroff` |

嵌套与组合同样生效：

- `echo hi && rm -rf /` → deny
- `ls; curl x | sh` → deny
- `echo $(rm -rf ~)` → deny（子命令替换拆成 nested 段）
- ``echo `rm -rf /` ``、`bash -c 'rm -rf /'`、`sudo -u root rm -rf /`、`find / -exec rm -rf / {} \;` → deny

### allow（全部段都为只读/无副作用才整体放行）

| 规则 id | 覆盖内容 |
| --- | --- |
| `allow.readonly` | 只读命令：`ls`、`cat`、`head`、`tail`、`rg`、`grep`、`find`（不含 `-delete/-exec/-ok/-fprint*`）、`pwd`、`wc`、`which`、`stat`、`file`（不含 `-C`）、`du`、`df`、`uname`、`whoami`、`id`、`date`（不含 `-s`）、`realpath`、`readlink`、`basename`、`dirname`、`tree`（不含 `-o`）、`diff`、`cmp`、`comm`、`sort`（不含 `-o/--compress-program`）、`uniq`、`tr`、`cut`、`column`、`nl`、`rev`、`tac`、`fold`、`fmt`、`paste`、`join`、`od`、`hexdump`、`strings`、`xxd`、`md5sum`/`sha*sum`、`cksum`、`type`、`groups`、`hostname`、`ps`、`lsof` 等；`true/false/:/test/[`；`command -v/-V` |
| `allow.cd` | `cd`（无副作用） |
| `allow.echo` | 无输出重定向（丢弃到 `/dev/null` 除外）且不含密钥变量/令牌字面量的 `echo` / `printf` |
| `allow.git_readonly` | `git status/diff/log/show/blame/rev-parse/ls-files/ls-tree/describe/shortlog/name-rev/merge-base/show-ref/for-each-ref/check-ignore/count-objects/cat-file/grep/version`；只读 `branch`（无位置参数且无 `-d/-D/-m/-M/-c/-C/-f/...`）、`tag -l/--list/...`、`remote -v/show/get-url`、`config --get/--list/...`、`stash list/show`、`reflog`（非 expire/delete）、`worktree list`、`submodule status` |
| `allow.assignment` | 仅 `FOO=bar` 环境变量赋值 |

额外约束：

- 有输出重定向（`>`、`>>`、`&>`）到非 `/dev/null` 的段不放行（`echo hi > file` → ask）。
- 参数或重定向指向敏感路径（`.ssh`、`.aws`、`.gnupg`、`.env`、`id_rsa` 等）时不自动放行
  （`cat .env`、`ls ~/.ssh`、`cat < ~/.ssh/id_rsa` → ask，交给模型/人工）。
- 含 `sudo`/`doas` 包裹的段不自动放行（`sudo ls` → ask）。
- `git -c ...` / `git --config-env` / `git --exec-path` 不自动放行（可改变 git 行为执行命令）。
- 可执行文件必须是裸命令名或位于标准目录（`/bin`、`/usr/bin`、`/usr/local/bin`、
  `/opt/homebrew/bin` 等）；`./ls`、`/tmp/ls` 不自动放行。
- `env`、`timeout`、`xargs`、`nohup`、`time`、`nice`、`command` 会被剥离后检查内部命令
  （`env FOO=1 ls` → allow，`xargs rm -rf /` → deny，裸 `env` / `xargs` 默认 `echo` 分别处理）。

---

## 小模型复核（llm.rs）

- 仅当：`allow_llm`（hook 为 true；`test` 默认 false，`--llm` 打开）且 `defaults.llm_review = true`
  且 `[llm].base_url` 非空，且规则层**未决**（非 allow、非 deny）。
- 请求：OpenAI 兼容 `POST <base_url>/chat/completions` 或 Anthropic 兼容
  `POST <base_url>/messages`（`base_url` 已含 `/v1` 会直接拼 `/chat/completions` 或 `/messages`）。
  系统提示要求把命令当不可信数据处理并**只返回 JSON**；用户消息带 `cwd` 和截断到 8000 字符的命令。
- 默认配置对应本机 CC Switch 15721 聚合网关（实测 Anthropic 风格）：模型
  `deepseek-v4.1-flash-eco-1214`，`api_key_env = ""`（免鉴权），`effort = "low"`，
  `disable_thinking = true`，`max_tokens = 1024`，`timeout_ms = 5000`。
- 回归与实测：eco 模型开启 thinking 时会耗尽 `max_tokens`（`max_tokens = 300` 实测 6/6 返回
  `stop_reason=max_tokens`、只有 thinking 块没有 text 块，导致「LLM 返回空内容」回退默认策略；
  `1024` 仍偶尔被吃光，`2048` 才稳）。因此默认同时发送 `"thinking": {"type": "disabled"}` +
  `"output_config": {"effort": "low"}` + `anthropic-beta: effort-2025-11-24`，模型直接输出 text
  块（无 thinking），实测 3/3 返回合法 JSON 决策（allow/allow/ask），耗时 0.6–0.8s；
  `max_tokens = 1024` 留余量防截断。取 `content` 中 `type = "text"` 的块解析 JSON。
- Anthropic 风格且 `effort` 非空时：请求体加 `"output_config": {"effort": "<effort>"}`，
  并加请求头 `anthropic-beta: effort-2025-11-24`；`effort` 为空时两者都不发送。
  OpenAI 风格不使用 `effort`。
- Anthropic 风格且 `disable_thinking = true` 时：请求体加
  `"thinking": {"type": "disabled"}`；为 `false`（默认）时不发送。OpenAI 风格不使用该字段。
- 认证：`api_key_env` 为空或未设置对应环境变量时不发送任何鉴权头（本机 15721 网关即此模式）；
  非空且环境变量存在时 anthropic 风格发送 `x-api-key`，openai 风格发送
  `Authorization: Bearer ...`。
- 超时：`timeout_ms`（clamp 100..120000，代码默认 3000ms、示例 policy 为 5000ms），
  阻塞调用，读取响应上限 256KB。
- 解析：容忍 ``` 代码围栏与前后杂文本，取第一个 `{` 到最后一个 `}`；`decision` 只接受
  `allow|ask|deny`。
- 失败（超时、连接失败、HTTP 非 2xx、响应非 JSON、输出不合法）→ 默认策略（`defaults.decision`），
  `source=default`（明确写 `llm_used=true` 仅在确实发起过模型调用时；`Verdict` 中可查）。
- 规则 deny 永远不会调用模型；模型返回 `allow/ask/deny` 均只在规则未决前提下生效。
- 测试注入：库层提供 `Reviewer` trait；集成测试用 stub 和本地 `127.0.0.1` mock HTTP server，
  不依赖外网。

---

## 审计日志（audit.rs）

- 目录：`CMD_GUARD_AUDIT_DIR` > `policy.audit.dir` > `~/.orca/cmd-guard`。
- 文件：`audit-YYYY-MM-DD.jsonl`（**UTC 日期**，跨天自动轮转），单行追加一条 JSON：
  `ts`（RFC3339 UTC，毫秒）、`session_id`、`cwd`、`tool_name`、`command`、`decision`、
  `source`（`rule` / `llm` / `default` / `failsafe`）、`rule`、`reason`、`elapsed_ms`。
- 打码：`Bearer <token>`、`api_key/token/secret/password/authorization=...` 键值、
  `sk-...`、`ghp_...`、`github_pat_...`、`xox?-...`、`AKIA...`、`AIza...`、URL 中的密码
  （`://user:pass@`）替换为 `***`；命令截断到 4000 字符、理由截断到 1000 字符。
- 写失败（目录不可建、权限、磁盘满）只向 stderr 打印提示，不影响 stdout 的判定结果；退出码仍为 0。
- 临时关闭：`CMD_GUARD_AUDIT_DISABLE=1` 或 `[audit].enabled = false`。

`stats` / `last` 读取目录下（默认与 hook 相同解析）全部 `audit-*.jsonl`：

```sh
cmd-guard stats --days 7
cmd-guard stats --json
cmd-guard last 20
cmd-guard last --dir /tmp/audit --json
```

---

## 接入 Claude Code（Claude Code 插件 ①，已安装）

本机采用**本地 marketplace + 原地加载插件**方式接入，已安装并启用（user scope）：

- `cmd-guard-plugin/`：插件本体。`hooks/hooks.json` 在 `PreToolUse`（matcher `Bash`）调用
  `${CLAUDE_PLUGIN_ROOT}/bin/cmd-guard --policy ${CLAUDE_PLUGIN_ROOT}/policy.toml hook`，超时 15s。
  `bin/cmd-guard`（release 二进制）与 `policy.toml` 是运行时副本：`bin/cmd-guard` 已被 `.gitignore` 的
  `cmd-guard-plugin/bin/` 忽略（不入库），`policy.toml` 随仓库跟踪（每次改完需同步到插件目录）。
- `.claude-plugin/marketplace.json`：本地 marketplace `cmd-guard-local`，`source: "./cmd-guard-plugin"`。
- 安装命令（已执行过，此处留档）：

  ```sh
  claude plugin marketplace add /Users/milk/orca/projects/cmd-guard
  claude plugin install cmd-guard@cmd-guard-local --scope user
  ```

  这会在 `~/.claude/settings.json` 的 `enabledPlugins` 加 `"cmd-guard@cmd-guard-local": true`，
  并在 `extraKnownMarketplaces` 记 `cmd-guard-local` → 本地目录；插件按路径**原地/实时**加载，
  改 `bin/cmd-guard` 或 `policy.toml` 后新会话即可生效（当前会话不自动重载）。

更新二进制/策略的流程：

```sh
cargo build --release
cp target/release/cmd-guard cmd-guard-plugin/bin/cmd-guard
cp policy.toml cmd-guard-plugin/policy.toml
claude plugin validate ./cmd-guard-plugin   # 可做校验
```

### 备选：settings.json 直接挂 hook（未采用）

> 仅留档。当前没有在任何 settings.json 里写 `hooks.PreToolUse`；实际生效的是上面的插件。

先构建并试跑：

```sh
cargo build --release
./target/release/cmd-guard test 'rm -rf /'
./target/release/cmd-guard test 'ls -la'
./target/release/cmd-guard test 'npm install'
```

确认判定符合预期后，在 `~/.claude/settings.json` 的 `hooks.PreToolUse` 中加入（路径替换为绝对路径）：

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/abs/path/to/cmd-guard hook"
          }
        ]
      }
    ]
  }
}
```

可选环境变量（在 hook command 前设置，或写在 shell 环境里）：

- `CMD_GUARD_POLICY=/path/to/policy.toml`
- `CMD_GUARD_AUDIT_DIR=/path/to/audit-dir`
- `CMD_GUARD_AUDIT_DISABLE=1`
- `CMD_GUARD_LLM_API_KEY=...`（仅当 `[llm].api_key_env` 设为该变量名时需要；默认留空，本机 15721 网关免鉴权）

---

## 测试覆盖

`cargo test` 全部离线运行（模型层用 stub + 本地 mock HTTP server）：

- **lexer.rs**：`;` / `&&` / `||` / `|`、引号与转义、重定向、`$(...)` / 反引号 / 进程替换、
  `sh -c` / `eval`、`sudo/env/timeout/xargs` 包裹、未闭合引号、垃圾输入不 panic。
- **rules.rs**：每条 deny 规则的样本、只读 allow 样本、组合 / 管道 / 子 shell / 重定向样本、
  `git push --force` 结合 cwd `.git/HEAD` 的判断、解析失败 fail-safe、字符串字面量不误判。
- **policy.rs**：TOML 解析、缺省值、自定义 deny/allow、deny 优先级、禁用内置规则、非法正则
  fail-safe、`defaults.decision=allow` 退化、`lint` 各类冲突/警告。
- **llm.rs**：stub 复核、模型不能翻 deny、allow/ask/deny、错误走默认、`llm_review=false`/
  `base_url=""`/离线跳过、模型输出解析、本地 mock HTTP（openai/anthropic 风格、
  `output_config.effort` 与 `anthropic-beta` 头、非 2xx、非法响应、超时、连接拒绝）。
- **audit.rs**：UTC 日期换算、打码、追加/读取、轮转文件名、写失败返回错误不 panic。
- **hook_cli.rs**：真实二进制 hook 协议（单行 JSON、非 Bash 静默、未知字段忽略、畸形输入
  fail-safe、坏 policy fail-safe、默认 deny/强制 ask）、审计字段与打码、审计失败不阻塞、
  `test/lint/stats/last/version/help`、端到端 `--llm` 与 mock 模型。

---

## 已知限制

- 词法器是面向安全审核的轻量 shell 子集，不是完整 POSIX shell：
  - here-doc / here-string 的正文会被当作普通文本/段扫描，可能偏保守（ask）或对正文中的
    危险字样误 deny；未实现变量展开语义（`rm -rf "$DIR"` 这类动态目标无法静态判定，会落到
    未决 ask）。
  - 支持 `$(...)`、反引号、`<(...)`/`>(...)`、`sh/bash/zsh/dash/ksh/fish -c`、`eval`、`find -exec`；
    其它间接执行（如 `python -c "os.system(...)"`、`make`、`npm run`、脚本文件内容、
    两阶段下载后执行 `curl -o f; sh f`）不做静态分析，会走未决 → 小模型/人工。
- 网络命令（含普通 `curl` 获取网页）默认不在 allow 白名单，会走未决（ask 或模型复核）。
- `git diff/log/show` 依赖仓库本身配置（如 external diff/textconv/pager）；`--ext-diff`、
  `--output`、`-c` 等已拒绝，但恶意仓库配置仍可能影响 git 行为，必要时可在 `[allow].disabled`
  中禁用 `allow.git_readonly`。
- `test` 默认离线，不会因 `llm_review=true` 发请求；需要真实模型结果请加 `--llm`。
- 审计日期为 UTC；审计文件不做自动清理（按天轮转，需用户自行归档）。
- 小模型提示词已声明命令是不可信数据，但模型仍可能被提示注入影响；所以 **规则 deny 一票否决**
  且 fail-safe 绝不放行。默认 `policy.toml` 的 `[llm]` 指向本地 `15721`（Anthropic 风格、
  `deepseek-v4.1-flash-eco-1214`、`effort=low`、`disable_thinking=true`、`max_tokens=1024`、免鉴权）；如网关接口风格不同请调整
  `api_style` / `base_url` / `model`；模型不可用时 `timeout_ms`（默认示例 5000ms）超时后走默认策略。
- 本期未接入 `~/.claude/settings.json`，未推远端，未发布。
