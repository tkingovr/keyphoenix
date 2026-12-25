FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
# Packages may not run their own scripts while installing.
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS server
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /keyphoenix ./cmd/keyphoenix && mkdir /data

# No shell, no package manager, not root.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=server /keyphoenix /keyphoenix
COPY --from=server --chown=nonroot:nonroot /data /data
COPY LICENSE THIRD_PARTY_NOTICES.md /
EXPOSE 8080
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/keyphoenix", "healthcheck"]
ENTRYPOINT ["/keyphoenix"]
