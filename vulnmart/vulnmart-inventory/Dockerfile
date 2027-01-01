FROM golang:1.23-alpine AS builder

WORKDIR /app

COPY go.mod .
COPY main.go .

RUN go build -o inventory main.go

FROM alpine:3.21

WORKDIR /app

COPY --from=builder /app/inventory .

USER 10001

EXPOSE 8202

CMD ["./inventory"]
