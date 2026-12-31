from . import code, config, deps, iac, network, pentest, posture, protection, secrets, services, websec

CHECK_MODULES = {
    "secrets": secrets,
    "code": code,
    "deps": deps,
    "config": config,
    "iac": iac,
    "websec": websec,
    "protection": protection,
    "pentest": pentest,
    "services": services,
    "posture": posture,
    "network": network,
}
