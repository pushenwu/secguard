from . import code, config, deps, network, posture, secrets

CHECK_MODULES = {
    "secrets": secrets,
    "code": code,
    "deps": deps,
    "config": config,
    "posture": posture,
    "network": network,
}
