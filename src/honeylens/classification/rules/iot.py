"""Text attack-detection rules — group: iot.

Auto-relocated from classification/text_rules.py (Phase 2 / T8). The rule
literals are verbatim; edit rules here, not in the façade.
"""

import re


def register(add):
    add("IOT_ATTACK", "mqtt_connect", r"\x10.{1,4}MQTT", re.DOTALL)

    add(
        "IOT_ATTACK",
        "mqtt_anonymous_connect",
        r"MQTT.{1,10}(anonymous|guest|admin|test|mqtt|user)",
        re.IGNORECASE | re.DOTALL,
    )

    add("IOT_ATTACK", "mqtt_wildcard_subscribe", r"\x82.{2,6}(\x00[\x01-\x10])?#", re.DOTALL)

    add("IOT_ATTACK", "mqtt_sys_topic_subscribe", r"\x82.{2,20}\$SYS", re.DOTALL)

    add(
        "IOT_ATTACK",
        "mqtt_control_publish",
        r"(command|control|actuator|valve|pump|motor|relay|switch|setpoint)\x00",
        re.IGNORECASE,
    )

    # An injection is something executable in the VALUE, not a `command` key in the object.
    #
    # The pattern used to be `\{[^}]*("command"|"cmd"|…)[^}]*\}` -- any JSON object with one of
    # those keys. That is the shape every command-protocol decoy of ours writes:
    # `{"phase": "command", "command": "...", "dst_port": 25}`. So the rule matched our own
    # serialisation, on every port, and the port gate let it past because the gate tested the
    # attack TYPE and this rule is typed IOT_ATTACK rather than MQTT_ATTACK.
    #
    # Measured on sensor-a 2026-11-05: 237,286 rows on :25, 9,825 on :21, 9,075 on :6379, 5,238 on
    # :11211. By command on port 25: `AUTH LOGIN` 63,730, `RSET` 61,604, `QUIT` 54,478,
    # `EHLO localhost` 53,628. 261,531 IOT_ATTACK rows in all, 259,002 carrying that and
    # nothing else -- so a quarter of a million rows said "IoT attack" about SMTP punctuation.
    #
    # `{"command": "ON"}` is what MQTT is FOR, so the value must carry a shell metacharacter,
    # a substitution, or a named binary.
    add(
        "IOT_ATTACK",
        "mqtt_command_injection",
        r"\{[^}]*\"(?:command|cmd|action|execute)\"\s*:\s*\"[^\"]*"
        r"(?:[;|`]|\$\(|\$\{|&&|\|\||\b(?:wget|curl|nc|ncat|sh|bash|busybox|chmod|reboot|rm)\b)",
        re.IGNORECASE,
    )

    add(
        "IOT_ATTACK",
        "mqtt_industrial_topic",
        r"(factory|plant|plc|scada|sensor|actuator|hmi)/(control|command|write|set)",
        re.IGNORECASE,
    )

    add(
        "IOT_ATTACK",
        "mqtt_weak_credentials",
        r"MQTT.{1,20}(password|admin123|12345|default|changeme|mqtt|test)",
        re.IGNORECASE | re.DOTALL,
    )

    add(
        "IOT_ATTACK",
        "mqtt_scanner_mqttsa",
        r"(mqttsa|mqtt.?scan|mqtt.?brute|mqtt.?fuzz)",
        re.IGNORECASE,
    )

    add(
        "IOT_ATTACK",
        "mqtt_mosquitto_exploit",
        r"(mosquitto.*(exploit|vuln|cve)|CVE.*(mosquitto|mqtt))",
        re.IGNORECASE,
    )

    add(
        "IOT_ATTACK",
        "mqtt_will_injection",
        r"MQTT.{4}\x04.{0,20}(last.?will|lwt|testament)",
        re.IGNORECASE | re.DOTALL,
    )

    add("IOT_ATTACK", "coap_discovery", r"\x40\x01.{2}\.well-known/core", re.DOTALL)

    add("IOT_ATTACK", "coap_put_request", r"\x40\x03", re.DOTALL)  # CoAP PUT

    add("IOT_ATTACK", "coap_delete_request", r"\x40\x04", re.DOTALL)  # CoAP DELETE

    add("IOT_ATTACK", "amqp_connection", r"AMQP\x00\x00\x09\x01", re.DOTALL)

    add(
        "IOT_ATTACK",
        "zigbee_network_key",
        r"(zigbee|zwave).*(network.?key|link.?key|trust.?center)",
        re.IGNORECASE,
    )

    add(
        "IOT_ATTACK",
        "lorawan_key_extraction",
        r"(lorawan|lora).*(app.?key|nwk.?key|dev.?eui)",
        re.IGNORECASE,
    )

    add(
        "IOT_ATTACK",
        "iot_default_login",
        r"(device|sensor|gateway|iot|embedded|firmware).*(admin:admin|root:root|user:user|admin:password|admin:1234)",
        re.IGNORECASE,
    )

    # --- smart home: hubs and devices, split into "what is here?" and "do something" ---------
    #
    # Replaces `smart_home_attack`, typed IOT_ATTACK:
    #     (home.?assistant|homekit|smartthings|tuya|nest).*(api|key|token|password)
    # A product word anywhere, then any of four common words anywhere after it. Measured on
    # the fleet 2026-12-03..05: what it matched was SMTP logins whose user name contains
    # `nest` (`nestor…`, `honest…`) followed by the record's own `password` key -- six rows a
    # day on one sensor, each then counted as more than a credential attempt and sent to a
    # model. It matched no smart-home request at all.
    #
    # What the fleet does receive (14 days, seven sensors, own traffic excluded): requests for
    # Home Assistant's configuration files, a `/homeassistant` path from a multi-product
    # scanner, and the hub accounts (`homeassistant`, `openhab`, `nodered`, `mosquitto`) as
    # SSH and SMTP user names. No sensor presents a smart-home product, so device-specific
    # requests are rare here; those shapes come from the products' documented local APIs.
    #
    # Every pattern is anchored on a URL path or on a character that only precedes a word in
    # a URL, so a user name or a password can not match; the classifier also applies the
    # whole family to HTTP traffic only. A bare request for a guessed path is recon; an
    # attack is a request that changes state or reaches past the product's own API.
    add(
        "SMART_HOME_RECON",
        "smart_home_recon_home_assistant",
        r"/(?:auth/(?:providers|login_flow)\b|api/(?:discovery_info|onboarding|hassio|supervisor"
        r"|states|error_log|camera_proxy|config/core|config/config_entries)\b|hassio/|lovelace\b"
        r"|config/(?:configuration|secrets|automations|scripts|known_devices|ip_bans)\.yaml"
        r"|\.storage/(?:auth|core\.|onboarding|hassio)|home-assistant(?:_v2)?\.(?:log|db)"
        r"|\.homeassistant/)",
        re.IGNORECASE,
    )

    # The product named in a path, a host name or a query string. The lookbehind is what
    # keeps `"username": "homeassistant"` out: in a URL the word follows one of these.
    add(
        "SMART_HOME_RECON",
        "smart_home_recon_product_name",
        r"(?<=[/.:=_-])(?:home[-_]?assistant|hassio|hass\.io|openhab|domoticz|node-?red"
        r"|homebridge|tasmota|zigbee2mqtt|esphome|iobroker|jeedom|homeseer|smartthings|tuya"
        r"|homekit)",
        re.IGNORECASE,
    )

    # openHAB, Domoticz, Homebridge, Node-RED, Fibaro, Vera, FHEM. `/rest/services` is left
    # out on purpose: on the fleet it is the tail of `/arcgis/rest/services`.
    add(
        "SMART_HOME_RECON",
        "smart_home_recon_hub_api",
        r"(?<![\w/])/(?:rest/(?:items|things|bindings|systeminfo|sitemaps|inbox|addons)\b"
        r"|basicui/app|habpanel/|paperui/|json\.htm\?type=|api/auth/(?:noauth|settings|wallpaper)\b"
        r"|red/(?:red\.min\.js|keymap\.json|theme)\b|ui_base/|api/settings/info\b|port_3480/"
        r"|cgi-bin/cmh/|fhem(?:[?/]|\b))",
        re.IGNORECASE,
    )

    # Shelly, Tasmota, Sonoff DIY, Hue, Google Cast, Roku, Sonos, HomeKit accessories: the
    # read-only calls that identify the device and list what it controls.
    add(
        "SMART_HOME_RECON",
        "smart_home_recon_device_api",
        r"(?<![\w/])/(?:shelly\b|rpc/(?:Shelly|Sys|WiFi|Switch|Cover|Light|Script|Webhook|KVS"
        r"|Schedule|Cloud|MQTT|BLE)\.(?:Get|List)[A-Za-z]*|cm\?(?:user=[^&\s]{0,64}&password="
        r"[^&\s]{0,64}&)?cmnd=status|zeroconf/(?:info|signal_strength|getState)\b"
        r"|api/nouser/config\b|api/[A-Za-z0-9-]{16,40}/(?:lights|groups|sensors|scenes|schedules"
        r"|config)\b|setup/(?:eureka_info|configured_networks|scan_results|supported_timezones"
        r"|offer)\b|query/(?:device-info|apps|active-app|media-player)\b"
        r"|xml/device_description\.xml|status/zp\b|pair-(?:setup|verify)\b)",
        re.IGNORECASE,
    )

    # Home Assistant: a service call, a template render, the Supervisor reached through the
    # ingress path with a traversal (the 2023 authentication bypass), and a traversal that
    # ends in one of its secret-bearing files.
    add(
        "SMART_HOME_ATTACK",
        "smart_home_attack_home_assistant",
        r"/api/(?:services/[a-z0-9_]{1,40}/[a-z0-9_]{1,60}|template\b"
        r"|hassio(?:_ingress)?/[^\s\"']{0,80}(?:\.%09\.|\.\./|%2e%2e)|config/config_entries/flow\b)"
        r"|(?:\.\./|%2e%2e[/%]|\.%09\./)(?!\.\./|%2e%2e|\.%09)[^\s\"']{0,120}"
        r"(?:secrets\.yaml|configuration\.yaml"
        r"|\.storage/auth|home-assistant_v2\.db)",
        re.IGNORECASE,
    )

    # A device told to do something: switch, flash firmware, change its Wi-Fi or its
    # password, reboot. Tasmota's `cmnd=` is an attack for every command except `Status`.
    add(
        "SMART_HOME_ATTACK",
        "smart_home_attack_device_control",
        r"(?<![\w/])/(?:cm\?(?:user=[^&\s]{0,64}&password=[^&\s]{0,64}&)?cmnd=(?!status)[a-z]"
        r"|relay/\d{1,2}\?turn=|rpc/(?:Switch\.(?:Set|Toggle)|Cover\.(?:Open|Close|GoToPosition)"
        r"|Light\.(?:Set|Toggle)|Shelly\.(?:Reboot|FactoryReset|Update|SetAuth|PutUserCA)"
        r"|WiFi\.SetConfig|Sys\.SetConfig|Script\.(?:Create|PutCode|Start|Eval)|Webhook\.Create)\b"
        r"|ota\?url=|settings/(?:login|ap|sta)\?(?:enabled|ssid|key|username|password)="
        r"|zeroconf/(?:switch|switches|ota_flash|ota_unlock|wifi|startup|pulse|dimmable)\b"
        r"|setup/(?:reboot|set_eureka_info|forget_wifi|connect_wifi|save_wifi)\b"
        r"|keypress/[A-Za-z]|api/[A-Za-z0-9-]{16,40}/(?:lights|groups)/\d{1,3}/(?:state|action)\b)"
        r"|\"devicetype\"\s*:\s*\"",
        re.IGNORECASE,
    )

    # A hub told to do something: Domoticz commands, Homebridge's configuration editor and
    # terminal, Vera's Lua actions, a Fibaro action, an openHAB add-on install.
    add(
        "SMART_HOME_ATTACK",
        "smart_home_attack_hub_control",
        r"(?<![\w/])/(?:json\.htm\?[^\s\"']{0,200}(?:type=command|param=(?:switchlight|udevice"
        r"|addhardware|updatehardware|system_reboot|system_shutdown|execute_script|adduser"
        r"|updateuser))|api/(?:config-editor|platform-tools/(?:terminal|linux|docker)"
        r"|backup/download|server/restart)\b|port_3480/data_request\?[^\s\"']{0,200}"
        r"(?:lu_action|id=action|RunLua)|api/callAction\b"
        r"|rest/(?:addons|extensions)/[^\s\"'/]{1,80}/install\b)",
        re.IGNORECASE,
    )

    # A Node-RED flow that carries an `exec` node: deploying one is command execution on the
    # hub. Both key orders, because the editor does not fix one.
    add(
        "SMART_HOME_ATTACK",
        "smart_home_attack_node_red_exec_flow",
        r"\"type\"\s*:\s*\"exec\"[^{}]{0,600}\"command\"\s*:"
        r"|\"command\"\s*:[^{}]{0,600}\"type\"\s*:\s*\"exec\"",
    )

    add(
        "IOT_ATTACK",
        "iiot_gateway_probe",
        r"(iiot|edge.?gateway|fog.?node).*(config|admin|debug)",
        re.IGNORECASE,
    )
