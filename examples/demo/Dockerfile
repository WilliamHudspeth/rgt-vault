# The browser demo in a container, for macOS, Windows, or a machine without Go. From the repository root:
#   docker build -t rgt-vault-demo -f examples/demo/Dockerfile .
#   docker run --rm --init -p 127.0.0.1:8770:8770 rgt-vault-demo      then open http://127.0.0.1:8770
# A throw-away demo, not a way to deploy the vault.
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go/go.mod go/go.sum go/
RUN cd go && go mod download
COPY go go
COPY examples/demo examples/demo
ENV CGO_ENABLED=0
RUN mkdir /out && (cd go && go build -trimpath -o /out/rgt-vault ./cmd/rgt-vault) \
 && (cd examples/demo && go build -trimpath -o /out/console ./console)

# Python only plays the attacker who edits the audit database in the last step.
FROM python:3.13-slim-bookworm
COPY --from=build /out/ /usr/local/bin/
RUN useradd --create-home demo
USER demo
EXPOSE 8770
# 0.0.0.0 is the container's own address: publish the port on 127.0.0.1, as above.
ENTRYPOINT ["console", "--bin", "/usr/local/bin/rgt-vault", "--listen", "0.0.0.0"]
