FROM scratch
ARG TARGETARCH
COPY dist/${TARGETARCH}/traceira-agent /traceira-agent
USER 65532:65532
ENTRYPOINT ["/traceira-agent", "run"]
