# kubernetes-seccomp-profile-transition-validator
验证 seccomp profile 迁移、Pod 重启和能力

纯本地模拟工具:**不连接 Kubernetes API**，不依赖任何集群。所有输入
(Pod SecurityContext、profile 文件、节点版本、容器状态、重启事件)均以
JSON / dict 形式提供，用于离线验证从 `RuntimeDefault` 迁移到
`Localhost` seccomp profile 的过渡过程。

## 环境

- Python 3.8.2+(仅标准库，无第三方依赖)

## 功能

- 计算每个容器的有效 seccomp profile(`runtime/default` / `empty` /
  localhost profile / 阻塞)
- 处理缺失 profile 文件、未重启的旧 Pod、节点 profile 同步延迟、回滚到
  `RuntimeDefault`
- 输出:
  - `erroneous_allows`:空 profile 错误放行的系统调用
  - `blocked_pods`:因 profile 未同步而被 kubelet 阻塞的 Pod
  - `recovery_order`:恢复顺序(错误放行优先，按暴露面降序;其次阻塞
    Pod;最后待重启的旧 Pod)

节点行为按 kubelet 版本区分:`>= v1.19` 时 Localhost profile 缺失会阻塞
容器创建;更早版本会静默回退为空 profile(放行全部系统调用)。

## 使用

```bash
python seccomp_transition.py examples/input.json
```

输入 JSON 结构:

```json
{
  "now": 20,
  "node": {"name": "node-a", "version": "v1.27.3",
           "profile_sync": {"strict": 15}},
  "profiles": {"strict": {"defaultAction": "SCMP_ACT_ERRNO",
                          "syscalls": {"read": "SCMP_ACT_ALLOW"}}},
  "pods": [{"name": "web", "started_at": 0,
            "containers": [{"name": "app",
                            "seccompProfile": {"type": "Localhost",
                                               "localhostProfile": "strict"},
                            "observed_syscalls": ["read", "ptrace"]}]}],
  "restart_events": [{"pod": "web", "container": "app", "time": 10}]
}
```

- `profile_sync`:profile 名 -> 同步到节点的时间(`null`/缺失表示未同步)
- `initialSeccompProfile`:容器过渡前的 spec(用于模拟旧 Pod 与回滚)
- 重启事件可携带新的 `seccompProfile`,表示该次重启时的 spec 变更

也可以作为库调用:`evaluate_cluster(cluster, now)`。

## 测试

```bash
python -m unittest
```

覆盖 profile 更新、节点同步延迟、Pod 重启、缺失 profile、旧 Pod、回滚
与恢复顺序。
