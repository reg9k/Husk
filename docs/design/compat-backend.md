# Compat Backend 设计：默认快路径之外的受控退路

> 状态：**设计 + 原型（experimental）**，未在真机验证。
> 目标验证机：Samsung Galaxy S22 Ultra SM-S908N（韩国版；Snapdragon 8 Gen 1，Android 16，
> kernel 5.10，4 KiB 页）。截至本文写作，**没有**在这台机器上的实测结果。
> 相关文档：[ARCHITECTURE](../ARCHITECTURE.md)、[LIMITATIONS](../LIMITATIONS.md)、
> [BENCHMARKS](../BENCHMARKS.md)、[compat-layer](compat-layer.md)。

## 0 · 一句话

Husk 仍是默认快路径：进程内 GOT 改写、零 `ptrace`、syscall 直达内核。对 loader 接不住的 ELF
（静态链接、raw `svc #0`），提供一个**可选的 compat backend** 作为退路：现在用 proot，
将来评估 seccomp-notify。**一个 tracee 只允许一个运行时**，绝不把 Husk loader 和 proot
叠在同一条进程树里。

本文区分三类措辞：

- **FACT**：仓库已有实现或已记录的真实测量；
- **PLANNED**：设计目标，尚未实现；
- **UNVERIFIED**：未在目标机或任何真机上验证。

## 1 · 问题

**FACT：** Husk 的路径兼容层有两个前置条件：

1. 进程必须由 Husk loader 启动并完成 GOT 改写；
2. 路径操作必须经过 libc 导出的函数入口（PLT/GOT）或构建期补上的 libc 槽位。

因此以下两类 ELF 绕过路径层：

- **静态 ELF**：没有 `PT_INTERP`，Husk loader 根本不会被映射。`execve` 那一步只改环境变量
  （`HOME` / `XDG_*` / `TMPDIR` / `PWD`），文件路径不改写。现有文档已把它列为缺口。
- **动态 ELF + 自己的 raw `svc #0`**：有 `PT_INTERP`，程序能起来，但它在自己的可执行段里
  直接发起路径类系统调用，不经过 GOT，也不经过 libc 包装函数。

典型例子是 Bun / OpenCode 一类自带运行时、直接发 syscall 或静态链接的程序。它们不是
“Husk 慢”，而是“Husk 的机制接不住”。

**不是目标：** 让 Husk 对这些程序也保持零 `ptrace`，或把所有程序都搬进 compat backend。
默认路径与基准结论仍只描述 Husk 快路径。

## 2 · 架构

### 2.1 一条进程树只跑一个运行时

```
宿主启动器 / husk run
  │
  ├─ 1. 分类器（ELF 特征 + 显式覆盖）→ verdict: husk | compat
  │
  ├─ verdict=husk ──────► Husk loader（libld.so）+ path-shim
  │                        进程内 GOT 改写，零 ptrace
  │
  └─ verdict=compat ────► compat slot
                            └─ backend: proot（现在）
                                  └─ 后续候选: seccomp-notify（PLANNED）
```

约束（**PLANNED，规则已定**）：

- 分类发生在**启动前**，由宿主侧启动器完成；`execve` 之前决定，进程启动后不换运行时。
- 一个 tracee 及其子进程只属于一个运行时。Husk 进程里不嵌套 proot；proot 进程里不加载
  Husk 的 `libld.so`。
- 子进程默认继承父进程的运行时；需要换带时由宿主启动器另起一条进程树，不在进程内切换。
- 现有 `execve` 特殊路径（识别 `PT_INTERP` 并改走 Husk loader）只在 verdict=husk 时生效。

### 2.2 Backend 接口（PLANNED）

用一个很薄的接口隔离“怎么跑”：

| 方法 / 字段 | 语义 |
|---|---|
| `supports(elf) -> verdict` | 对目标 ELF 给出 `husk` / `compat` / `unknown` |
| `launch(plan)` | 按 rootfs、guest cwd、argv、env、stdio/fd 继承和生命周期拉起 tracee |
| `plan.rootfs` | 应用私有 rootfs 路径 |
| `plan.cwd` | guest 内工作目录 |
| `plan.env` | 仅含该 backend 需要的最小环境，不混入另一运行时的变量 |
| `plan.devices` | 允许暴露的设备节点子集（默认不扩权） |
| `diagnose()` | 返回 backend 可用性：`ptrace` 权限、proot 二进制与 loader 路径 |

**FACT：** 当前仓库已有 `nr-tools compat classify`（ELF 分类器，主机侧 CLI 单测）与
`tools/compat/run-proot.sh`（proot 手动入口，参数沿用 LinuxHub 2.0 `prootCommandLegacy` 的调用）。
Rust 运行时内的自动选路、`NR_COMPAT`/每应用开关与防双翻译守卫仍为 **PLANNED**。

## 3 · 分类规则

### 3.1 自动分类

| 类别 | 判定 | 结论 |
|---|---|---|
| 静态 ELF | 没有 `PT_INTERP`（无论 `ET_EXEC` 还是 static PIE `ET_DYN`） | `compat` |
| 动态 ELF + 自有 raw path `svc #0` | 有 `PT_INTERP`，且在其**自己的可执行 `PT_LOAD` 段**里出现路径类 syscall 的 `svc #0`（`openat` / `openat2` / `newfstatat` / `unlinkat` / `mkdirat` / `renameat*` / `execve` / `execveat` 等） | `compat` |
| 其它动态 ELF | 路径操作经 libc / 已接管入口 | `husk`（默认） |
| 非 ELF / 非 aarch64 / 损坏 ELF | 解析失败、程序头越界 | 报错退出（不猜 backend） |
| 判定不明 | 合法 ELF 但无法证明存在路径类 raw svc | 保持 `husk` 并记录日志，不自动切 proot |

要点：

- **只扫描目标 ELF 自己的可执行段**，不把 loader、libc、DSO 里的 `svc` 算进来；
  glibc 本身当然有 `svc #0`。
- 动态 ELF 的 raw svc 判定必须同时看 syscall 号与寄存器约定，避免把 `getpid` 这类无路径调用
  误判。保守优先：误判成 proot 会让普通程序白白付出 3.7–6.8× 的代价。
- 分类结果是**每次 exec 一项**的证据，写入会话日志，便于用户回答“为什么这个程序走了 proot”。

### 3.2 手动覆盖

| 入口 | 取值 | 行为 |
|---|---|---|
| `NR_COMPAT` 环境变量 | `auto`（默认） | 按 3.1 自动分类 |
| `NR_COMPAT` | `husk` | 强制走 Husk loader，即使分类器判 `compat` |
| `NR_COMPAT` | `proot` | 强制走 compat backend，即使分类器判 `husk` |
| 宿主 App 每应用开关 | 同上三值 | 覆盖该应用会话的默认值；不写全局配置 |

**PLANNED：** `NR_COMPAT` 解析与宿主侧每应用开关尚未实现；当前只能手工调用原型脚本。
`proot` 强制值用于调试和用户自救，不能成为默认值。

## 4 · 不双重翻译

这是本设计最硬的约束：

1. **proot tracee 使用 `PROOT_LOADER`**（proot 自带的 guest loader），不得使用 Husk 的
   `libld.so`。两者都会改写/解析 guest 路径；叠加后同一路径被翻译两次，loader 还会互相
   覆盖 GOT，故障形态不可预测（崩溃、路径错乱、死循环）。
2. **优先宿主侧启动。** LinuxHub 的宿主进程（Java/Kotlin 或 native）根据分类结果直接启动
   proot；不要从已经加载 Husk loader 的进程里 fork/exec 出 proot。
3. **环境隔离。** 启动 proot 前清除 `NR_ROOTFS` / `NR_LD` / `NR_LIBRARY_PATH` 等 Husk loader
   变量；启动 Husk 前清除 `PROOT_LOADER` / `PROOT_TMP_DIR`。不通过 `LD_PRELOAD` 注入
   `path-shim`。
4. **启动前自检（PLANNED）。** 启动器校验 `PROOT_LOADER` 实际路径/哈希不是 Husk 的
   `libld.so`；若发现当前进程已由 Husk loader 装载，拒绝启动 compat，并提示从宿主侧重试。
5. **子进程继承。** 静态程序里的 `execve`/shebang 由 proot 继续跟踪；不允许在 compat 树中间
   再切回 Husk loader。

**FACT：** 原型 `run-proot.sh` 只做了第 1、3 条的环境设置，第 4 条守卫尚未实现。

## 5 · 约束与已知缺口

| 项 | 现状 | 说明 |
|---|---|---|
| 静态程序 `execve` / shebang | proot 内可用（随 tracee 继承） | 静态 ELF 调 `execve` 时，proot 跟踪子进程；解释器同样在 proot 下运行。Husk 侧仍接不住，只能走 compat |
| `io_uring` | 未处理 | `IORING_OP_OPENAT*` 等异步提交绕过 syscall 边界，proot 与 seccomp-notify 都看不到；需要路径翻译的程序不能依赖 `io_uring` |
| `/dev/GPU` / DRM / V4L2 | 未中介 | proot 把 `/dev` 绑进 guest，但 GPU/DRM/V4L2 的 ioctl、buffer、fence 语义不做桥接；硬件加速、相机、视频硬解不保证可用 |
| 性能 | proot 按 syscall 征税 | 参考机上路径密集负载比 Husk 慢 **3.7–6.8×**（不同路径密集负载项，见 BENCHMARKS）；大块顺序 I/O 差距小。只应作为退路 |
| `ptrace` 占用 | 每 tracee 一个 tracer | 需要 app 域允许 `ptrace`；SELinux / `yama.ptrace_scope` / seccomp 可能直接拒绝，此时 compat 不可用。调试器与 proot 也互斥 |
| 多进程 / 线程 | 随 tracee 树 | proot 跟踪整条进程树，进程越多开销与故障面越大；不是常驻翻译进程 |
| 设备覆盖 | 无 S22 数据 | Android 16、kernel 5.10、Snapdragon 8 Gen 1、4 KiB 页；`ptrace` 是否放行、proot 能否起 tracee 均 **UNVERIFIED** |
| 安全边界 | 不是沙箱 | 与 Husk 相同：compat backend 也不是隔离方案，不用于不可信代码 |

## 6 · 验证状态

**FACT：**

- 原型脚本与说明在 `tools/compat/`，只做手工调用；没有进入默认启动路径。
- 参数来自 LinuxHub 2.0 的基准 proot 调用，未针对 compat 场景重新验收。
- 仓库现有的 3.7–6.8× 是**其它参考设备**上 Husk 对 PRoot 的路径负载差距，不是 S22 的
  compat 测量。

**UNVERIFIED（全部待做）：**

- S22 Ultra SM-S908N 上 proot 是否能拉起静态 ELF / raw-svc 程序；
- 该机 app 域是否允许 `ptrace`（SELinux、`yama`、seccomp）；
- Bun / OpenCode 的实际可用性与失败模式；
- 分类器对真实二进制的误判率；
- 同机 Husk vs compat 的性能数字；
- 长稳、子进程、信号、终端交互。

在拿到上述结果前，文档与 README 只能写“实验性、未验证”，不能写成“已支持”。

## 7 · 分阶段与决策点

| 阶段 | 内容 | 出口判据 |
|---|---|---|
| P0 原型（当前） | `nr-tools compat classify` 分类器 + `tools/compat/run-proot.sh` 手工调用；不自动选路 | 分类器单测通过；脚本可复现 LinuxHub 2.0 的 proot 启动参数 |
| P1 手动覆盖与宿主侧路由 | `NR_COMPAT`、宿主侧启动路径、防双翻译守卫 | 分类表在语料上可复核；负向用例确认不叠 loader |
| P2 显式开启的自动退路 | 每应用开关 / 会话级 `auto`；默认仍是 Husk；日志记录 verdict | S22 真机验证通过前默认关闭 |
| P3 seccomp-notify 评估 | 对比 `SECCOMP_RET_USER_NOTIF` 后端 | 见下 |

### 决策点

- **D1（P1 后）：自动分类是否默认开启？** 需要先证明误判不会把普通程序送进慢路径；
  否则默认 `auto` 只记日志、不切换。
- **D2（P2 后）：是否接受 proot 作为发布能力？** 取决于 S22 的 `ptrace` 可用性、
  稳定性和用户实际需求。
- **D3（P3）：seccomp-notify 是否值得做？** 候选动机是避免 `ptrace` 占用；但要评估：
  内核是否支持 `SECCOMP_RET_USER_NOTIF`（Android 16 / kernel 5.10 需实测）、
  监督进程无法被 tracee 依赖、TOCTOU、fd 传入、性能与实现复杂度。若收益不成立，
  保留 proot 或维持“不支持”的诚实边界。
- **D4：设备节点策略。** 是否允许 compat 会话绑定 `/dev/GPU`、DRM、V4L2；默认按最小权限，
  未验证前不承诺硬件加速。
- **D5：失败时的行为。** `ptrace` 被拒、proot 缺失、守卫发现双翻译时，直接报错并保持
  Husk 默认路径，不静默降级到未验证状态。
