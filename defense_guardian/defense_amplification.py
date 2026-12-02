def calculate_dai(
    alert_pressure,
    rule_churn,
    pcap_pressure,
    resource_pressure,
    source_churn
):

    weights = {
        "alert": 0.25,
        "rule": 0.25,
        "pcap": 0.15,
        "resource": 0.25,
        "source": 0.10
    }

    components = {
        "alert": alert_pressure,
        "rule": rule_churn,
        "pcap": pcap_pressure,
        "resource": resource_pressure,
        "source": source_churn
    }

    for name, value in components.items():

        if not 0 <= value <= 1:
            raise ValueError(
                f"{name} pressure must be between 0 and 1"
            )

    dai = sum(
        components[name] * weights[name]
        for name in weights
    )

    return round(dai * 100, 2)
