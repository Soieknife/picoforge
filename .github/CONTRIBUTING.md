# 贡献指南

首先，感谢你考虑为 PicoForge 做出贡献！正是像你这样的贡献者帮助这个项目为所有人变得更好。我们非常感谢你的时间、精力和改进这个工具的兴趣。

本文档概述了向 `picoforge` 项目贡献内容的指南和工作流程。



## 目录

1. [获取代码（源代码克隆）](#1-获取代码源代码克隆)
2. [基本工作流程](#2-基本工作流程)
3. [代码样式与格式](#3-代码样式与格式)
4. [拉取请求（PR）提交流程](#4-拉取请求pr提交流程)
5. [审查流程](#5-审查流程)
6. [沟通渠道（贡献前请先讨论）](#6-沟通渠道贡献前请先讨论)
7. [行为准则](#7-行为准则)
8. [法律声明](#8-法律声明)



## 1. 获取代码（源代码克隆）

主要仓库托管在 GitHub 上，但也有只读镜像。**镜像只能用于在本地克隆源代码。**

| 平台                    | URL                                                                    |
| :-------------------------- | :--------------------------------------------------------------------- |
| **GitHub（主要来源）** | [https://github.com/librekeys/picoforge.git](https://github.com/librekeys/picoforge.git) |
| **GitLab 镜像**           | [https://gitlab.com/librekeys/picoforge](https://gitlab.com/librekeys/picoforge) |
| **Codeberg 镜像**         | [https://codeberg.org/librekeys/picoforge](https://codeberg.org/librekeys/picoforge) |
| **Disroot 镜像**          | [https://git.disroot.org/librekeys/picoforge](https://git.disroot.org/librekeys/picoforge)



## 2. 基本工作流程

1. 复刻仓库
2. 创建功能分支 (`git checkout -b feature/amazing-feature`)
3. 提交你的更改 (`git commit -m 'Add amazing feature'`)
4. 推送到该分支 (`git push origin feature/amazing-feature`)
5. 直接向 `main` 分支发起 Pull Request。



## 3. 代码样式与格式

- 遵循标准 Rust 编码指南，并与 PicoForge 源代码的现有风格保持一致。
- 提交前始终使用 `cargo fmt` 自动格式化代码。
- 编写清晰、简洁的提交信息。
- 新增功能时务必更新文档。
- 发布更改前，尽可能在多个平台上进行测试。



## 4. 拉取请求（PR）提交流程

- 在提交 Pull Request 之前，请确保你已遵循我们 [Pull Request 模板](PULL_REQUEST_TEMPLATE.md) 中的检查清单。
- 请确保在构建时于每一层结束前移除所有安装或构建依赖项，并验证代码能够成功编译。
- 在继续之前，请查看本仓库中[完成拉取请求的一般步骤](#2-基本工作流程)。
- 验证拉取请求的关键方面之一是确认它没有破坏任何现有工作。请确保代码能够编译、通过所有测试，并且所有 CI 检查均无错误运行。
- 发起 Pull Request（PR）时，请明确请求其中一位维护者进行审查。根据 PR 所更改的内容，标记仓库维护者或软件包维护者。
- 有关项目的更多信息，请查阅 [README.md](../README.md)。



## 5. 审查流程

- 我们的审查者和维护者利用业余时间为该项目做贡献。请耐心等待，他们可能需要几天时间审查、批准或要求你修改 PR。我们真诚感谢你的工作，并希望它能很好地融入项目。
- 如果你的 PR 超过 2 周仍无人回复，欢迎在评论中标记主要维护者 (`@lockedmutex`) 以引起其注意。



## 6. 沟通渠道（贡献前请先讨论）

Matrix 是我们首选的直接沟通方式，其次是 Discord。
- **Matrix**：[加入我们的 Matrix 房间](https://matrix.to/#/%23librekeys:matrix.org)
- **Discord**：[加入我们的 Discord 服务器](https://discord.gg/6wYBpSHJY2)
- **讨论**：[GitHub Discussions](https://github.com/librekeys/picoforge/discussions)
- **问题**：[GitHub Issues](https://github.com/librekeys/picoforge/issues)

## 7. 行为准则

我们致力于为所有人提供一个友好且鼓舞人心的社区。请在与项目相关的所有互动中保持礼貌和尊重。

## 8. 法律声明

通过向 PicoForge 项目贡献代码、文档或其他资产，贡献者同意其内容 100% 由本人创作，拥有对该内容必要的权利，并且可以按照项目现有许可证提供该内容。
