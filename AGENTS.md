# MyNet 编译入口

开始构建前先读 ../AGENTS.md 和 ../mynet_ctl/docs/knowledge-base/AGENTS.md §1.10。

Windows 测试包和发布包均使用编译机 root@192.168.100.20 的 /opt/mynet-club。源码以本机工作区为准，用 rsync 同步到编译机，在编译机上构建、校验、打包，只取回产物。192.168.0.5 是 Windows 测试机。编译机不可用时先报告，不自行改用 Mac 交叉编译。
