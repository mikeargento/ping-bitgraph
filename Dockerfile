# The enclave image: one static program. Nothing else is in it, and nothing about any chip.
FROM scratch
COPY enclave /
ENTRYPOINT ["/enclave"]
