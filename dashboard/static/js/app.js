// ============================================================
// CYBER AI SOC
// AI ANALYSIS + LIVE SECURITY EVENT PROCESSOR
// ============================================================

(function () {

    console.log("🧠 CYBER AI Analysis module loaded");


    // ========================================================
    // HELPERS
    // ========================================================

    function setText(id, value) {

        const element =
            document.getElementById(id);

        if (element) {
            element.textContent =
                value ?? "-";
        }
    }


    function firstValue(object, keys, fallback = "-") {

        if (!object || typeof object !== "object") {
            return fallback;
        }

        for (const key of keys) {

            const value = object[key];

            if (
                value !== undefined &&
                value !== null &&
                value !== ""
            ) {
                return value;
            }
        }

        return fallback;
    }


    function numberValue(
        object,
        keys,
        fallback = 0
    ) {

        const value =
            firstValue(
                object,
                keys,
                fallback
            );

        const number =
            Number(value);

        return Number.isFinite(number)
            ? number
            : fallback;
    }


    function normalizeConfidence(value) {

        if (
            value === undefined ||
            value === null ||
            value === ""
        ) {
            return 0;
        }

        let confidence =
            Number(value);

        if (!Number.isFinite(confidence)) {
            return 0;
        }

        // AI models often return 0.95
        if (
            confidence > 0 &&
            confidence <= 1
        ) {
            confidence *= 100;
        }

        return Math.max(
            0,
            Math.min(
                100,
                confidence
            )
        );
    }


    function normalizeRisk(value) {

        const risk =
            Number(value);

        if (!Number.isFinite(risk)) {
            return 0;
        }

        return Math.max(
            0,
            Math.min(
                100,
                risk
            )
        );
    }


    // ========================================================
    // GET NESTED OBJECTS
    // ========================================================

    function getPacket(event) {

        if (
            event.packet &&
            typeof event.packet === "object"
        ) {
            return event.packet;
        }

        if (
            event.packet_info &&
            typeof event.packet_info === "object"
        ) {
            return event.packet_info;
        }

        return event;
    }


    function getNetflow(event) {

        if (
            event.netflow &&
            typeof event.netflow === "object"
        ) {
            return event.netflow;
        }

        if (
            event.features &&
            typeof event.features === "object"
        ) {
            return event.features;
        }

        return {};
    }


    function getGuardian(event) {

        if (
            event.guardian &&
            typeof event.guardian === "object"
        ) {
            return event.guardian;
        }

        return {};
    }


    function getIntel(event) {

        if (
            event.intel &&
            typeof event.intel === "object"
        ) {
            return event.intel;
        }

        if (
            event.threat_intelligence &&
            typeof event.threat_intelligence === "object"
        ) {
            return event.threat_intelligence;
        }

        return {};
    }


    // ========================================================
    // MAIN AI ANALYSIS
    // ========================================================

    function updateAnalysis(event) {

        if (!event) {
            return;
        }


        console.log(
            "🧠 COMPLETE AI EVENT:",
            event
        );


        const packet =
            getPacket(event);

        const flow =
            getNetflow(event);

        const guardian =
            getGuardian(event);

        const intel =
            getIntel(event);


        // ====================================================
        // AI PREDICTION
        // ====================================================

        const prediction =
            firstValue(
                event,
                [
                    "prediction",
                    "attack",
                    "threat",
                    "attack_type",
                    "threat_type"
                ],
                "BENIGN"
            );


        // ====================================================
        // CONFIDENCE
        // ====================================================

        const confidence =
            normalizeConfidence(
                firstValue(
                    event,
                    [
                        "confidence",
                        "ai_confidence",
                        "prediction_confidence"
                    ],
                    firstValue(
                        guardian,
                        ["confidence"],
                        0
                    )
                )
            );


        // ====================================================
        // RISK
        // ====================================================

        const risk =
            normalizeRisk(
                firstValue(
                    event,
                    [
                        "risk_score",
                        "score",
                        "risk"
                    ],
                    firstValue(
                        guardian,
                        ["risk_score"],
                        0
                    )
                )
            );


        // ====================================================
        // ACTION
        // ====================================================

        const action =
            firstValue(
                event,
                [
                    "action",
                    "defender_action",
                    "response",
                    "mitigation"
                ],
                firstValue(
                    guardian,
                    ["action"],
                    "MONITOR"
                )
            );


        // ====================================================
        // TOP AI CARDS
        // ====================================================

        setText(
            "analysis-prediction",
            String(
                prediction
            ).toUpperCase()
        );


        setText(
            "analysis-attack",
            "Detected security event"
        );


        setText(
            "analysis-confidence",
            Math.round(
                confidence
            ) + "%"
        );


        setText(
            "analysis-risk",
            Math.round(
                risk
            )
        );


        setText(
            "analysis-action",
            String(
                action
            ).toUpperCase()
        );


        // ====================================================
        // SEVERITY
        // ====================================================

        let severity =
            "LOW RISK";


        if (risk >= 80) {

            severity =
                "CRITICAL";

        }
        else if (risk >= 50) {

            severity =
                "HIGH RISK";

        }
        else if (risk >= 20) {

            severity =
                "MEDIUM RISK";

        }


        setText(
            "analysis-severity",
            severity
        );


        // ====================================================
        // PACKET INFORMATION
        // ====================================================

        const sourceIP =
            firstValue(
                packet,
                [
                    "src_ip",
                    "source_ip"
                ],
                firstValue(
                    event,
                    [
                        "src_ip",
                        "source_ip",
                        "source",
                        "ip"
                    ],
                    "-"
                )
            );


        const destinationIP =
            firstValue(
                packet,
                [
                    "dst_ip",
                    "destination_ip"
                ],
                firstValue(
                    event,
                    [
                        "dst_ip",
                        "destination_ip"
                    ],
                    "-"
                )
            );


        const protocol =
            firstValue(
                packet,
                [
                    "protocol",
                    "transport"
                ],
                firstValue(
                    event,
                    [
                        "protocol",
                        "transport"
                    ],
                    "-"
                )
            );


        const sourcePort =
            firstValue(
                packet,
                [
                    "src_port",
                    "source_port"
                ],
                firstValue(
                    event,
                    [
                        "src_port",
                        "source_port"
                    ],
                    "-"
                )
            );


        const destinationPort =
            firstValue(
                packet,
                [
                    "dst_port",
                    "destination_port"
                ],
                firstValue(
                    event,
                    [
                        "dst_port",
                        "destination_port"
                    ],
                    "-"
                )
            );


        const packetSize =
            firstValue(
                packet,
                [
                    "packet_size",
                    "size",
                    "length"
                ],
                firstValue(
                    event,
                    [
                        "packet_size",
                        "size",
                        "length"
                    ],
                    "-"
                )
            );


        setText(
            "analysis-source",
            sourceIP
        );


        setText(
            "analysis-destination",
            destinationIP
        );


        setText(
            "analysis-protocol",
            protocol
        );


        setText(
            "analysis-src-port",
            sourcePort
        );


        setText(
            "analysis-dst-port",
            destinationPort
        );


        setText(
            "analysis-size",
            packetSize
        );


        // ====================================================
        // AI DECISION
        // ====================================================

        setText(
            "decision-prediction",
            String(
                prediction
            ).toUpperCase()
        );


        setText(
            "decision-confidence",
            Math.round(
                confidence
            ) + "%"
        );


        setText(
            "decision-risk",
            Math.round(
                risk
            ) + "/100"
        );


        setText(
            "decision-action",
            String(
                action
            ).toUpperCase()
        );


        setText(
            "decision-confidence-label",
            Math.round(
                confidence
            ) + "%"
        );


        const confidenceBar =
            document.getElementById(
                "decision-confidence-bar"
            );


        if (confidenceBar) {

            confidenceBar.style.width =
                Math.round(
                    confidence
                ) + "%";

        }


        // ====================================================
        // EXPLANATION
        // ====================================================

        const reason =
            firstValue(
                event,
                ["reason"],
                firstValue(
                    guardian,
                    ["reason"],
                    "The detection engine identified network activity."
                )
            );


        const explanation =
            document.getElementById(
                "ai-explanation"
            );


        if (explanation) {

            explanation.innerHTML = `

                <div class="explanation-item">

                    <span class="explanation-icon">
                        01
                    </span>

                    <div>

                        <strong>
                            Detection reason
                        </strong>

                        <p>
                            ${escapeHTML(reason)}
                        </p>

                    </div>

                </div>


                <div class="explanation-item">

                    <span class="explanation-icon">
                        02
                    </span>

                    <div>

                        <strong>
                            AI prediction
                        </strong>

                        <p>
                            The AI engine classified this
                            activity as
                            ${escapeHTML(
                                String(prediction).toUpperCase()
                            )}
                            with
                            ${Math.round(confidence)}%
                            confidence.
                        </p>

                    </div>

                </div>


                <div class="explanation-item">

                    <span class="explanation-icon">
                        03
                    </span>

                    <div>

                        <strong>
                            Defence decision
                        </strong>

                        <p>
                            The defence engine selected
                            ${escapeHTML(
                                String(action).toUpperCase()
                            )}
                            based on the calculated
                            risk score of
                            ${Math.round(risk)}/100.
                        </p>

                    </div>

                </div>

            `;
        }


        // ====================================================
        // NETFLOW
        // ====================================================

        setText(
            "feature-packet-count",
            firstValue(
                flow,
                [
                    "packet_count",
                    "packets"
                ],
                "-"
            )
        );


        setText(
            "feature-pps",
            firstValue(
                flow,
                [
                    "packets_per_second",
                    "pps"
                ],
                "-"
            )
        );


        setText(
            "feature-duration",
            firstValue(
                flow,
                [
                    "duration"
                ],
                "-"
            )
        );


        setText(
            "feature-bps",
            firstValue(
                flow,
                [
                    "bytes_per_second",
                    "bps"
                ],
                "-"
            )
        );


        setText(
            "feature-bytes",
            firstValue(
                flow,
                [
                    "total_bytes",
                    "bytes"
                ],
                "-"
            )
        );


        setText(
            "feature-flow-count",
            firstValue(
                flow,
                [
                    "flow_count"
                ],
                "-"
            )
        );


        // ====================================================
        // THREAT INTELLIGENCE
        // ====================================================

        setText(
            "intel-reputation",
            firstValue(
                intel,
                ["reputation"],
                "-"
            )
        );


        setText(
            "intel-known-threat",
            firstValue(
                intel,
                ["known_threat"],
                "-"
            )
        );


        setText(
            "intel-country",
            firstValue(
                intel,
                ["country"],
                "-"
            )
        );


        setText(
            "intel-isp",
            firstValue(
                intel,
                ["isp"],
                "-"
            )
        );


        // ====================================================
        // DEFENDER
        // ====================================================

        setText(
            "defender-action",
            firstValue(
                guardian,
                ["action"],
                action
            )
        );


        setText(
            "defender-risk",
            firstValue(
                guardian,
                ["risk_score"],
                risk
            )
        );


        setText(
            "defender-reason",
            firstValue(
                guardian,
                ["reason"],
                reason
            )
        );


        // ====================================================
        // SYSTEM STATUS
        // ====================================================

        setText(
            "system-status",
            "SYSTEM OPERATIONAL"
        );


        console.log(
            "✅ AI Analysis UI updated"
        );

    }


    // ========================================================
    // HTML ESCAPE
    // ========================================================

    function escapeHTML(value) {

        return String(value)

            .replaceAll(
                "&",
                "&amp;"
            )

            .replaceAll(
                "<",
                "&lt;"
            )

            .replaceAll(
                ">",
                "&gt;"
            )

            .replaceAll(
                '"',
                "&quot;"
            )

            .replaceAll(
                "'",
                "&#039;"
            );
    }


    // ========================================================
    // SOCKET.IO
    // ========================================================

    if (
        typeof socket !== "undefined"
    ) {

        console.log(
            "🔌 Using existing Socket.IO connection"
        );


        socket.on(
            "security_event",
            function (event) {

                updateAnalysis(
                    event
                );

            }
        );


        socket.on(
            "threat",
            function (event) {

                updateAnalysis(
                    event
                );

            }
        );


        socket.on(
            "attack",
            function (event) {

                updateAnalysis(
                    event
                );

            }
        );

    }
    else {

        console.error(
            "❌ Socket.IO connection not found"
        );

    }

})();