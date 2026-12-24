FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM debian:trixie-slim
# flatpak keeps the catalogue of apps, and checks who signed it
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates flatpak && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home cloud && install -d -o cloud -g cloud -m 700 /data
COPY --from=build /src/target/release/splash-cloud /usr/local/bin/
USER cloud
# (nothing but /data and /tmp can be written to)
ENV DATA=/data PORT=8080 HOME=/tmp
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["splash-cloud", "--health"]
CMD ["splash-cloud"]
