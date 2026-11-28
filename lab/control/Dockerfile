# The control server. One static binary with the UI compiled into it, in an
# image with no shell, no package manager and nothing else to run — which is
# what you want from the one container in this stack holding the Docker socket.
#
# The Go release is pinned to the patch, and it is the same one go.mod names.
# `golang:1.26-alpine` floats, and `docker compose up --build` never pulls, so a
# machine that built the lab once kept compiling with that month's standard
# library — and this binary answers HTTP and speaks TLS to Docker. Bump the two
# together: with GOTOOLCHAIN=local, which this image sets, an older image than
# go.mod refuses to build rather than quietly using what it has.
FROM golang:1.26.11-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /control .

# debian13, because static-debian12 stopped being rebuilt in September 2026.
FROM gcr.io/distroless/static-debian13:latest
COPY --from=build /control /control
EXPOSE 8099
ENTRYPOINT ["/control"]
