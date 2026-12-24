FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS server
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /keyphoenix ./cmd/keyphoenix && mkdir /data

# No shell, no package manager, not root.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=server /keyphoenix /keyphoenix
COPY --from=server --chown=nonroot:nonroot /data /data
COPY LICENSE THIRD_PARTY_NOTICES.md /
EXPOSE 8080
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/keyphoenix", "healthcheck"]
ENTRYPOINT ["/keyphoenix"]
