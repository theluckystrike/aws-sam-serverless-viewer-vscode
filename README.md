# AWS SAM & Serverless Viewer for VS Code

Inspect `template.yaml`, `serverless.yml`, and `samconfig.toml` files in VS Code without running `sam`, `serverless`, `aws`, or making any network requests. Serverless manifests often hide wildcard IAM actions (`*` or `s3:*`), deprecated Lambda runtimes, public API Gateway routes without an authorizer, or hardcoded secret environment variables. This extension parses AWS SAM and Serverless Framework configs statically in plain JavaScript with zero cloud calls.

![AWS SAM & Serverless Viewer showing Lambda functions, API Gateway routes, IAM policy wildcard checks and environment variables](images/screenshot.png)

## What it opens

- `template.yaml`, `template.yml`, `sam-template.yaml`: `AWS::Serverless::Function`, `AWS::Lambda::Function`, `AWS::Serverless::Api`, `AWS::Serverless::HttpApi`, `Globals`, `Events`, `Policies`, and `Environment.Variables`.
- `serverless.yml` and `serverless.yaml`: `service`, `provider`, `functions`, HTTP/SQS/Schedule/S3 event triggers, `iamRoleStatements` or `iam.role.statements`, and `environment` blocks.
- `samconfig.toml`, `samconfig.yaml`: deployment profiles, stack names, S3 buckets, IAM capabilities, and `confirm_changeset` flags.
- Any matching file via the Command Palette or Explorer context menu (Open in AWS SAM & Serverless Viewer).
- Nothing to install, no AWS CLI invoked, no cloud or network calls.

## The free part

- Serverless summary bar: shows file format (`AWS SAM Template`, `Serverless Framework`, or `AWS SAM Config`), line count, Lambda function count, API route and trigger count, IAM policy count, env var count, and static findings.
- Functions & Runtimes view: lists every Lambda function with runtime, handler, memory, timeout, and architecture.
- Routes & Triggers view: shows API Gateway HTTP/REST paths, methods, authorizer settings, and SQS/SNS/S3/Schedule triggers.
- IAM & Env Vars view: lists IAM statements and environment variables across `Globals`, `provider`, and per-function blocks.
- Static Findings view: flags wildcard IAM actions or resources, deprecated Lambda runtimes, unauthenticated public routes, plaintext secrets in env vars, wildcard CORS, and unconfirmed SAM deploys.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown IAM and risk audit for one AWS SAM or Serverless file or a folder, compare two `template.yaml`, `serverless.yml` or `samconfig.toml` files in Markdown, or export Markdown and CSV Lambda, route and IAM matrices locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 500-line `template.yaml` or `serverless.yml` in plain text makes it easy to miss an `Action: "*"` inside a function policy, a `python3.8` runtime past end of support, or an HTTP endpoint with no authorizer. A local visual inspector puts functions, routes, IAM statements, env vars, and findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-aws-sam-serverless-viewer/](https://vscode.zovo.one/extensions/zovo-aws-sam-serverless-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
