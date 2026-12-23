# AEGIS Python SDK

A small dependency-free Python client for the AEGIS developer API.

## Install from a checkout

From the repository root:

```powershell
python -m pip install ./sdk/python
```

## Usage

```python
import os
from aegis_sdk import AegisClient

client = AegisClient(
    "http://127.0.0.1:8765",
    token=os.environ["AEGIS_API_TOKEN"],
)
project = client.create_project("storefront", "Storefront")
client.create_environment("storefront", "staging", "Staging")
```

Publish a service definition using a mapping that follows the OpenAPI contract
in `api/openapi.json`, deploy it, query its history, and promote it:

```python
client.publish_service("storefront", "staging", "web", definition)
result = client.deploy_service("storefront", "staging", "web")
history = client.deployment_history("storefront", "staging", "web")
client.promote_service("storefront", "staging", "web", "production")
```

The SDK never accepts a token as a URL parameter. Unencrypted HTTP is accepted
only for loopback addresses; use HTTPS for a separately secured remote API.
