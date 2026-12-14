shared_utils = import_module("../shared_utils/shared_utils.star")
constants = import_module("../package_io/constants.star")

SERVICE_NAME = "authenticatoor"
HTTP_PORT_NUMBER = 8080
CONFIG_DIRPATH_ON_SERVICE = "/etc/authenticatoor"
CONFIG_FILENAME = "config.yaml"

# URL the other services of the enclave verify tokens against. spamoor and
# assertoor take the expected token audience from this host ("authenticatoor"),
# so it is always part of the issued audience.
INTERNAL_URL = "http://{}:{}".format(SERVICE_NAME, HTTP_PORT_NUMBER)
INTERNAL_AUDIENCE = SERVICE_NAME

# ethPandaOps platform Authentik. Browsers log in through the "authenticatoor"
# application (its callback has to be registered there, so browser logins only
# work for registered issuers); command-line clients such as panda present a
# token of the "devnet-authenticatoor" application at /authentik/token.
AUTHENTIK_URL = (
    "https://authentik.analytics.production.platform.ethpandaops.io/application/o"
)

USED_PORTS = {
    constants.HTTP_PORT_ID: shared_utils.new_port_spec(
        HTTP_PORT_NUMBER,
        shared_utils.TCP_PROTOCOL,
        shared_utils.HTTP_APPLICATION_PROTOCOL,
    )
}


def launch_authenticatoor(
    plan,
    authenticatoor_params,
    global_node_selectors,
    global_tolerations,
    port_publisher,
    additional_service_index,
):
    config = new_config(authenticatoor_params)

    config_artifact = plan.render_templates(
        {
            CONFIG_FILENAME: shared_utils.new_template_and_data(
                "{{ .Config }}", {"Config": json.encode(config)}
            ),
        },
        "authenticatoor-config",
    )

    public_ports = shared_utils.get_additional_service_standard_public_port(
        port_publisher,
        constants.HTTP_PORT_ID,
        additional_service_index,
        0,
    )

    plan.add_service(
        SERVICE_NAME,
        ServiceConfig(
            image=authenticatoor_params.image,
            ports=USED_PORTS,
            public_ports=public_ports,
            files={CONFIG_DIRPATH_ON_SERVICE: config_artifact},
            cmd=["--config", CONFIG_DIRPATH_ON_SERVICE + "/" + CONFIG_FILENAME],
            ready_conditions=ReadyCondition(
                recipe=GetHttpRequestRecipe(
                    port_id=constants.HTTP_PORT_ID,
                    endpoint="/.well-known/openid-configuration",
                ),
                field="code",
                assertion="==",
                target_value=200,
            ),
            min_cpu=authenticatoor_params.min_cpu,
            max_cpu=authenticatoor_params.max_cpu,
            min_memory=authenticatoor_params.min_mem,
            max_memory=authenticatoor_params.max_mem,
            node_selectors=global_node_selectors,
            tolerations=shared_utils.get_tolerations(
                global_tolerations=global_tolerations
            ),
        ),
    )
    return INTERNAL_URL


def new_config(params):
    issuer = params.issuer if params.issuer != "" else INTERNAL_URL
    parent = parent_zone(issuer)

    audience = list(params.audience)
    if len(audience) == 0 and parent != "":
        audience.append(parent)
    if INTERNAL_AUDIENCE not in audience:
        audience.append(INTERNAL_AUDIENCE)

    scope_pattern = params.scope_pattern
    if scope_pattern == "":
        scope_pattern = "*." + parent if parent != "" else "*"

    providers = params.providers
    if len(providers) == 0:
        providers = [default_authentik_provider(issuer)]

    config = {
        "listen": ":{}".format(HTTP_PORT_NUMBER),
        "issuer": issuer,
        # jwks_uri in the discovery document: reachable from inside the enclave
        "externalURL": INTERNAL_URL,
        "audience": audience,
        "scopePattern": scope_pattern,
        "allowedReturnHosts": [scope_pattern],
        "tokenTTL": params.token_ttl,
        "signing": {
            "mode": "rs256",
            "rs256": {"privateKeyFile": "/tmp/private.pem", "generateIfMissing": True},
        },
        "providers": providers,
        "logging": {"level": "info", "format": "text"},
    }
    if len(params.grants) > 0:
        config["grants"] = params.grants
    for key, value in params.config.items():
        config[key] = value
    return config


def default_authentik_provider(issuer):
    return {
        "name": "authentik",
        "type": "oidc",
        "oidc": {
            "issuerURL": AUTHENTIK_URL + "/authenticatoor/",
            "callbackURL": issuer + "/authentik/callback",
            "clientId": "authenticatoor",
            "clientSecret": "unused-without-browser-login",
            "trustUnverifiedEmail": False,
            "bearer": {
                "issuerURL": AUTHENTIK_URL + "/devnet-authenticatoor/",
                "audiences": ["devnet-authenticatoor"],
            },
            "teamRules": [{"claim": "groups", "prefix": "team:"}],
        },
    }


# "https://auth.devnet-0.example.io" -> "devnet-0.example.io"; "" for a host
# without a parent zone ("http://authenticatoor:8080").
def parent_zone(url):
    host = url.split("://")[-1].split("/")[0].split(":")[0]
    parts = host.split(".")
    if len(parts) < 3:
        return ""
    return ".".join(parts[1:])
