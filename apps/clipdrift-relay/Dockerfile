# 多阶段构建极简 clipdrift-relay 单文件镜像（零数据库、纯内存转发）
FROM rust:1.88-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src

COPY Cargo.toml Cargo.lock* LICENSE ./
COPY crates/clipdrift-core ./crates/clipdrift-core
COPY apps/clipdrift-relay ./apps/clipdrift-relay

# 仅编译服务端二进制（独立构造精简 workspace 避免拉取桌面平台依赖）
RUN printf '[workspace]\nresolver = "3"\nmembers = ["crates/clipdrift-core", "apps/clipdrift-relay"]\n' > Cargo.workspace.tmp \
 && tail -n +12 Cargo.toml >> Cargo.workspace.tmp \
 && mv Cargo.workspace.tmp Cargo.toml \
 && cargo build --release --bin clipdrift-relay

FROM alpine:3.21
RUN adduser -D -H -s /sbin/nologin clipdrift
USER clipdrift
COPY --from=builder /src/target/release/clipdrift-relay /usr/local/bin/clipdrift-relay

ENV CLIPDRIFT_BIND=0.0.0.0:8787
EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/clipdrift-relay"]
