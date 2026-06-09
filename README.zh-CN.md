# secret-sentinel 中文说明

[English README](README.md)

`secret-sentinel` 是一个依赖很轻的 TypeScript CLI/SDK，用于扫描本地文本文件中的泄露密钥。它结合云厂商/平台 Token 规则和 Shannon 熵检查，默认跳过常见生成目录，并支持文本、JSON、SARIF 输出。

## 安装

```bash
npm install -g secret-sentinel
```

本地开发：

```bash
npm install
npm run build
npm test
```

## 使用方式

```bash
secret-sentinel .
secret-sentinel src config --ignore "vendor/**" --ignore "*.pem"
secret-sentinel . --json
secret-sentinel . --sarif > secret-sentinel.sarif
secret-sentinel examples/leaky.env.example --no-exit-code
```

## 检测内容

- AWS access key ID。
- GitHub `ghp_`、`gho_`、`ghu_`、`ghs_`、`ghr_` token。
- OpenAI `sk-` 和 `sk-proj-` API key。
- Slack、Stripe 等常见平台 Token。
- 赋值给 token、secret、key、password 等字段的高熵字符串。

默认忽略 `node_modules/**`、`dist/**`、`.git/**` 和 `coverage/**`。

更多示例：

- [真实 Demo](examples/demo/README.md)
- [GitHub Action 示例](examples/github-actions/ci.yml)
