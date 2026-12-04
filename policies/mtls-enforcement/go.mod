module github.com/wso2/gateway-controllers/policies/mtls-enforcement

go 1.26.10

// v0.5.2, not the v0.4.2 most policies pin: DownstreamTLS -- the
// connection-level client-certificate facts connection mode reads -- does not
// exist before it.
require github.com/wso2/api-platform/sdk/core v0.5.2
