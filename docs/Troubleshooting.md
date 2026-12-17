## 1. PicoForge 未检测到我的安全密钥，或 PicoForge 显示设备状态为“在线 - fido”，并且某些设置无法配置

pico-fido 固件默认使用“通用”USB 厂商 ID（VID）和产品 ID（PID），这些 ID 并未注册，因此 pcsc-lite 无法识别。

这意味着，如果你在安全密钥上烧录原版 pico-fido 固件，pcsc-lite 将无法识别它。
从 0.3.0 版本开始，PicoForge 实现了一种功能有限的回退方案：通过 FIDO 协议而非 PC/SC 连接安全密钥，以设置配置参数。
发生这种情况时，应用程序左下角的设备状态会显示橙色徽章“在线 - fido”，而不是绿色的“在线”徽章。

为避免此问题，我们计划获取一个可供开源社区自由使用的有效 VID/PID，并告知 pcsc-lite 团队，以便他们将其纳入 CCID 驱动程序。
不过目前有三种方法可以解决此问题。

### 1.1. 使用 PicoForge 中实现的 FIDO 回退方案
通过 FIDO 回退方案连接安全密钥时存在一些限制。PicoForge 可以在较新固件上读取 FIDO/设备信息，但硬件配置支持取决于 pico-fido 固件版本。

- 固件 7.0/7.2：PicoForge 可以在纯 FIDO 模式下写入有限的硬件配置集：VID/PID、LED GPIO、LED 亮度、LED 可调光/常亮，以及断电重启/重置行为。在纯 FIDO 模式下更改配置前，**必须设置安全 PIN**。
- 固件 7.4/7.6：PicoForge 不会在纯 FIDO 模式下写入硬件配置。请使用救援/PCSC 模式配置 VID/PID、产品名称、LED、触摸超时、LED 驱动器和曲线设置。

在支持旧版 FIDO 配置的固件上更改 VID/PID 后，请拔下并重新插入安全密钥，以使更改生效。之后 pcsc 应能正确检测到该密钥，你便可以查看和修改完整的配置参数集。
**当你打算将安全密钥分发给他人时，请务必注意更改 VID:PID 的法律影响**。在分发之前，你可能需要将其恢复为通用 VID:PID。

### 1.2. 烧录你从源代码构建且使用 pcsc-lite 可识别的 USB VID/PID 的固件
从法律角度讲，我们无法分发带有不属于我们的 USB VID 和 PID 的 pico-fido 固件。注册 USB vendorID 的成本也相当高。
这就是为什么我们在 GitHub 上构建并发布的 pico-fido 固件使用所谓的“通用”VID/PID。
但如果你从源代码构建固件供自己使用，可以选择使用 pcsc-lite 可识别的已知 VID/PID 来构建。
有关具体做法，请参阅 pico-fido 固件文档。

### 1.3. 将 pico-fido 的“通用”USB VID/PID 添加到你计算机上安装的 pcsc-lite CCID 驱动程序中
有一种变通方法可以让 pcsc-lite 识别使用“通用”VID/PID 的安全密钥：

#### 在可修改系统软件包所安装文件的 Linux 发行版上
你可以手动将通用 VID 和 PID 添加到 CCID 驱动程序的 `Info.plist` 文件中。
根据你的发行版，该文件可能位于类似路径：
- /usr/lib64/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist (Fedora)
- /usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist (Debian)

找到该文件后，请按如下方式修改：

1. 在 `ifdVendorID` 数组的**末尾**添加 VID
  ```xml
  <key>ifdVendorID</key>
  <array>
      ...
      <string>0xFEFF</string>
  </array>
  ```
2. 在 `ifdProductID` 数组的**末尾**添加 PID
  ```xml
  <key>ifdProductID</key>
  <array>
      ...
      <string>0xFCFD</string>
  </array>
  ```
3. 在 `ifdFriendlyName` 数组的**末尾**添加一个友好名称
  ```xml
  <key>ifdFriendlyName</key>
  <array>
      ... 
      <string>Pico Key</string>
  </array>
  ```
4. 重启 pcsc 守护进程
  ```bash
  sudo systemctl restart pcscd
  ```

#### 在 NixOS 上
在 NixOS 上，`Info.plist` 位于不可变的 nix store 中，因此无法手动编辑。
要修补该文件，你可以在 `/etc/nixos/configuration.nix` 中添加以下内容：
```nix
  # 覆盖 pcscd 插件列表，让带有 pico-fido 固件通用 VID/PID 的修补版 CCID 驱动生效
  services.pcscd.plugins = pkgs.lib.mkForce [
    (pkgs.ccid.overrideAttrs (oldAttrs: {
      nativeBuildInputs = (oldAttrs.nativeBuildInputs or []) ++ [ pkgs.xmlstarlet ];
      postInstall = (oldAttrs.postInstall or "") + ''
        plist="$out/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist"
        xmlstarlet ed -L -s "//key[text()='ifdVendorID']/following-sibling::array[1]" -t elem -n string -v "0xFEFF" "$plist"
        xmlstarlet ed -L -s "//key[text()='ifdProductID']/following-sibling::array[1]" -t elem -n string -v "0xFCFD" "$plist"
        xmlstarlet ed -L -s "//key[text()='ifdFriendlyName']/following-sibling::array[1]" -t elem -n string -v "Pico Key" "$plist"
      '';
    }))
  ];
```

#### 在其他不可变的 Linux 发行版上
我们尚不知道在其他不可变的 Linux 发行版上该如何实现。


## 2. RS-Key 在 Windows 上在线，但没有管理员权限时通行密钥不可用

如果日志包含 `FIDO Info fetch failed` 和 `Access is denied to this file`（`SCARD_E_NO_ACCESS`、`0x80100027`），则说明 Windows 拒绝了对 FIDO 应用的选择。
即使其他 CCID 应用正常工作，PC/SC 上也可能适用同样的限制。

请使用包含 RS-Key CCID 选择修复的最新版 PicoForge。PicoForge 会先识别 RS-Key，然后使用唯一的四字节前缀 `A0000006`（而不是 Windows 保留的完整 AID `A0000006472F0001`）选择其 FIDO 应用。发现和 CTAP 会话使用相同的选择命令。这适用于 RS-Key 现有的截断 AID 选择；如果安全密钥已支持通过 CCID 使用 FIDO，则无需更改固件。

请保持安全密钥上的 CCID 和 FIDO2 已启用，并保持 Windows 智能卡服务正在运行。连接成功时，日志会记录 `Using CTAP over CCID`。如果通行密钥仍然失败，请在报告中附上随后出现的 `FIDO Info fetch failed` 消息。


## 3. RS-Key 通过 CCID 正常工作，但 USB 身份字段为空

PHY 配置包含显式覆盖项，因此使用其构建身份的安全密钥可能没有存储的 VID/PID 或产品名称记录。此时这些字段必须来自 USB 元数据，而不是 PicoForge 选择的预设。

PicoForge 会解析所连接 PC/SC 读卡器的 Windows 设备实例 ID，以读取其实际 VID/PID，并查询该读卡器的制造商/型号属性。这无需打开受保护的 FIDO HID 接口，也无需更改安全密钥的固件。CTAP 和救援状态读取使用相同的元数据路径。驱动程序可以省略可选的字符串属性；不可用的字符串仍显示为未知。

在 macOS 和 Linux 上，HID 发现过程中找到的 USB 描述符元数据会与该密钥已验证的管理序列号一起保留。缺失的 CCID 状态字段仅从同一密钥的描述符中填充。这样既保留了 USB 身份显示，又使 CTAP 命令继续通过 CCID 传输；在 PIN 操作期间不会打开 HID 会话。当前状态值和 PHY 覆盖项优先于发现元数据。
