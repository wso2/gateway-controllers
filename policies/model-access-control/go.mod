module github.com/wso2/gateway-controllers/policies/model-access-control

go 1.26.10

// sdk/core v0.5.1 is the version the 1.2.0 gateway builds with; a newer one would raise
// the SDK for every policy in a 1.2.0 build. v0.5.1 has the lazy resource store and the
// fault codes this policy uses.
require github.com/wso2/api-platform/sdk/core v0.5.1
