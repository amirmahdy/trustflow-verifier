FROM golang:1.25 AS builder
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/trustflow-verifier ./cmd/server

FROM ghcr.io/sigstore/cosign/cosign:v2.4.0 AS cosign

FROM gcr.io/distroless/base-debian12:nonroot
COPY --from=builder /out/trustflow-verifier /usr/local/bin/trustflow-verifier
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
ENV PORT=8080
ENTRYPOINT ["/usr/local/bin/trustflow-verifier"]
