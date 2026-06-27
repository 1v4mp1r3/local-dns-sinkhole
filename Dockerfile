FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go test ./... && go build -ldflags="-s -w" -o /out/holepunch ./cmd/holepunch

FROM alpine:3.22
RUN adduser -D -H holepunch
USER holepunch
COPY --from=build /out/holepunch /usr/local/bin/holepunch
ENTRYPOINT ["holepunch"]

