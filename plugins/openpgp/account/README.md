# OpenPGP 账户库（实验性，未接入桌面）

不要向此原型提供日常主私钥、PIN、现有账户备份或真实联系人。当前没有面向用户的安全导入向导。这里描述库的边界和未来兼容性要求，不是发布说明。

## 托管账户

- `RecoveryCode::generate` 使用 32 字节随机数，`create` 建立 OpenPGP v6 Ed25519 仅认证其他密钥（certify）的主密钥。它不自动把主密钥作为设备认证密钥。恢复码与加密备份必须分开存放，禁止通过日志、命令行或远程服务传递。
- 主设备创建账户使用 `admin::create_primary`。同一个主密钥分别加密成离线恢复备份和本地 `AdminVault`。`device::sign_update` 仅接受后者和独立随机的 `AdminKey`，不再接收备份或恢复码。日常 TLS 只使用设备认证子密钥。管理密钥应由宿主单独保护，在用户确认操作后短暂解封，不得与管理库明文并存。当前只实现库接口，未接入系统存储、用户确认或设备申请通道。
- `check_recovery` 检查本格式的加密主密钥、预期完整指纹、绑定和解锁。恢复码验证不是主设备迁移：备份不含设备密钥、授权历史、信任列表或最新撤销信息。离线恢复后，先同步撤销状态，再开放自动接收。持有旧备份和恢复码的人仍有主密钥控制权。
- Windows `Pending::begin` 申请独立、仅签名的用户级 P-256 PCP 密钥。绑定必须保留原始创建时间。主设备应先核实新设备持有相应私钥、确认双方完整指纹，再经独立用户授权调用 `sign_update`。该函数生成 0x18 绑定或 0x28 撤销签名；绑定只设置 0x20 `[A]`，有效期从子密钥创建时计算。续签不会使已经撤销的密钥重新有效。
- `DeviceHistory` 只处理上述托管 v6 格式。必须先独立核实账户主密钥的有效性，再加载本地保留的全部已验证更新，最后合并对端材料。按签发时间选择最新绑定；同一秒签发且到期时间不同的绑定视为冲突，直到收到更新的有效绑定。已签名撤销优先且不可逆。这个对象只保留内存状态，不负责磁盘持久化和同步，不能用单次对端发送的证书替代本地历史。
- 客户端需独立验证主设备返回的签名后才能调用 `Pending::commit`，该接口仅核对公钥是否一致。保存回调必须原子写入用户私有目录，不能接受远端指定的本地引用。取消时尝试清理，异常退出仍可能留下孤立密钥。`Reference::open` 在返回签名器之前复核完整设备指纹。当前无独立签名代理或应用级 ACL，不能防止同用户进程调用密钥。
- 使用 Microsoft Platform Crypto Provider，不支持 P-256 时不得退回软件密钥。CI 编译 Windows 接口与实际 TPM 创建、重开、无 PIN 签名和清理是两类不同验证；后者为显式忽略的硬件测试。

## 已有 OpenPGP 账户：导出前检查（暂不支持导入）

主密钥和其他用途子密钥始终留在原管理器。以 GnuPG 为例，先用 `gpg --list-secret-keys --with-subkey-fingerprint` 区分主密钥和子密钥完整指纹；只选择独立 `[A]`，不要选择 `[S]`、`[E]` 或组合用途。将来若导入器已支持相应格式，可在受保护的本地目录使用：

```text
gpg --output account-public.pgp --export PRIMARY_FULL_FINGERPRINT
gpg --output device-secret.pgp --export-secret-subkeys "DEVICE_FULL_FINGERPRINT!"
```

`!` 强制选定子密钥。此命令**不保证**导出物受密码保护，也不保证所有客户端都能解析 GnuPG 的主密钥占位包。不要导出整个私钥环。Kleopatra 若只能备份整套私钥，不应使用该入口。硬件令牌上的不可导出密钥无法通过文件迁移。导入器必须在解密前检查包结构、资源上限和秘密材料范围，验证绑定、用途、有效期、撤销状态、完整指纹与公私钥对应关系，并确认目标硬件确实导入成功。文件加密或 TPM 封装软件私钥不能宣称为硬件内签名。跨设备复用相同子密钥时无法按设备分别撤销。

参考：[RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html)、[GnuPG 导出语义](https://www.gnupg.org/documentation/manuals/gnupg/Operational-GPG-Commands.html)、[Windows TPM](https://learn.microsoft.com/windows/security/hardware-security/tpm/tpm-fundamentals)。
