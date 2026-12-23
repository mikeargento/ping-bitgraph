# The enclave image: one static program and the list of targets with their pinned keys. Nothing else is in it.
FROM scratch
COPY enclave config.json /
ENTRYPOINT ["/enclave"]
