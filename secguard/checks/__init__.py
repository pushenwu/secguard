from . import code, config, deps, network, pentest, posture, secrets, services, websec

CHECK_MODULES = {
    "secrets": secrets,
    "code": code,
    "deps": deps,
    "config": config,
    "websec": websec,
    "pentest": pentest,
    "services": services,
    "posture": posture,
    "network": network,
}
