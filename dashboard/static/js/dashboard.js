const socket = io();

console.log("🛡️ CYBER AI SOC Dashboard Loaded");


// ============================================================
// GLOBAL STATE
// ============================================================

let latestThreatEvent = null;
let latestTrafficEvent = null;


// ============================================================
// SOCKET CONNECTION
// ============================================================

socket.on("connect", () => {
    console.log("✅ Connected to Socket.IO");
});

socket.on("disconnect", () => {
    console.log("❌ Disconnected from Socket.IO");
});

socket.onAny((event, data) => {
    console.log("📡 EVENT:", event, data);
});


// ============================================================
// SAFE VALUE
// ============================================================

function valueOrDash(value) {

    if (
        value === undefined ||
        value === null ||
        value === ""
    ) {
        return "-";
    }

    return value;
}


// ============================================================
// PACKET CHART
// ============================================================

const packetCtx =
    document.getElementById("packetChart");

const packetChart = new Chart(packetCtx, {

    type: "line",

    data: {

        labels: [],

        datasets: [{

            label: "Packets",

            data: [],

            borderColor: "#00FFFF",

            backgroundColor:
                "rgba(0,255,255,0.2)",

            borderWidth: 2,

            tension: 0.3,

            fill: true

        }]

    },

    options: {

        responsive: true,

        animation: false,

        scales: {

            y: {
                beginAtZero: true
            }

        }

    }

});


// ============================================================
// ATTACK CHART
// ============================================================

const attackCtx =
    document.getElementById("attackChart");

const attackChart = new Chart(
    attackCtx,
    {

        type: "pie",

        data: {

            labels: [
                "Normal",
                "SQL",
                "DDoS",
                "Malware"
            ],

            datasets: [{

                data: [
                    0,
                    0,
                    0,
                    0
                ]

            }]

        }

    }
);


// ============================================================
// RISK CHART
// ============================================================

const riskCtx =
    document.getElementById("riskChart");

const riskChart = new Chart(
    riskCtx,
    {

        type: "bar",

        data: {

            labels: [
                "Low",
                "Medium",
                "High",
                "Critical"
            ],

            datasets: [{

                label: "Threats",

                data: [
                    0,
                    0,
                    0,
                    0
                ]

            }]

        },

        options: {

            responsive: true,

            scales: {

                y: {
                    beginAtZero: true
                }

            }

        }

    }
);

// ============================================================
// LIVE TRAFFIC EVENT
// ============================================================

socket.on("traffic", function (data) {

    console.log("📡 LIVE TRAFFIC EVENT:", data);


    // --------------------------------------------------------
    // FIND LIVE TRAFFIC TABLE
    // --------------------------------------------------------

    const trafficTable =
        document.getElementById("traffic-table");


    if (!trafficTable) {

        console.error(
            "❌ traffic-table not found"
        );

        return;

    }


    const tbody =
        trafficTable.querySelector("tbody");


    if (!tbody) {

        console.error(
            "❌ traffic-table tbody not found"
        );

        return;

    }


    // --------------------------------------------------------
    // CREATE NEW ROW
    // --------------------------------------------------------

    const row =
        document.createElement("tr");


    // --------------------------------------------------------
    // TIME
    // --------------------------------------------------------

    const timeCell =
        document.createElement("td");

    timeCell.textContent =
        data.time || "-";


    // --------------------------------------------------------
    // SOURCE
    // --------------------------------------------------------

    const sourceCell =
        document.createElement("td");

    sourceCell.textContent =
        data.src_ip || "-";


    // --------------------------------------------------------
    // DESTINATION
    // --------------------------------------------------------

    const destinationCell =
        document.createElement("td");

    destinationCell.textContent =
        data.dst_ip || "-";


    // --------------------------------------------------------
    // PROTOCOL
    // --------------------------------------------------------

    const protocolCell =
        document.createElement("td");

    protocolCell.textContent =
        data.protocol || "-";


    // --------------------------------------------------------
    // PORT
    // --------------------------------------------------------

    const portCell =
        document.createElement("td");

    portCell.textContent =
        data.dst_port || data.src_port || "-";


    // --------------------------------------------------------
    // PACKET SIZE
    // --------------------------------------------------------

    const sizeCell =
        document.createElement("td");

    sizeCell.textContent =
        data.packet_size
            ? `${data.packet_size} B`
            : "-";


    // --------------------------------------------------------
    // STATUS
    // --------------------------------------------------------

    const statusCell =
        document.createElement("td");

    const status =
        data.status ||
        (
            data.attack
                ? data.attack
                : "MONITORED"
        );


    const statusBadge =
        document.createElement("span");


    statusBadge.className =
        "traffic-status";


    statusBadge.textContent =
        String(status).toUpperCase();


    statusCell.appendChild(
        statusBadge
    );


    // --------------------------------------------------------
    // ADD CELLS
    // --------------------------------------------------------

    row.appendChild(timeCell);

    row.appendChild(sourceCell);

    row.appendChild(destinationCell);

    row.appendChild(protocolCell);

    row.appendChild(portCell);

    row.appendChild(sizeCell);

    row.appendChild(statusCell);


    // --------------------------------------------------------
    // INSERT NEWEST EVENT AT TOP
    // --------------------------------------------------------

    tbody.prepend(row);


    // --------------------------------------------------------
    // KEEP ONLY LAST 25 EVENTS
    // --------------------------------------------------------

    while (tbody.rows.length > 25) {

        tbody.deleteRow(
            tbody.rows.length - 1
        );

    }

});


// ============================================================
// SECURITY EVENT
// ============================================================

socket.on(
    "security_event",
    function (event) {

        console.log("🚨 SECURITY EVENT:", event);

        latestThreatEvent = event;

        // ----------------------------------------------------
        // COUNTERS
        // ----------------------------------------------------

        const packetCount =
            document.getElementById("packet-count");

        const threatCount =
            document.getElementById("threat-count");

        const blockedCount =
            document.getElementById("blocked-count");

        if (packetCount) {
            if (event.total_packets !== undefined) {
                packetCount.innerText = event.total_packets;
            } else if (event.packets !== undefined) {
                packetCount.innerText = event.packets;
            }
        }

        const attack =
            String(
                event.attack ||
                event.prediction ||
                "BENIGN"
            ).toUpperCase();

        const score =
            Number(
                event.score ??
                event.risk_score ??
                0
            );

        if (threatCount) {
            if (event.total_threats !== undefined) {
                threatCount.innerText =
                    event.total_threats;
            } else if (
                attack !== "BENIGN" &&
                score > 0
            ) {
                const current =
                    Number(threatCount.innerText) || 0;

                threatCount.innerText =
                    current + 1;
            }
        }

        const action =
            String(
                event.action ||
                "MONITOR"
            ).toUpperCase();

        if (blockedCount) {
            if (event.total_neutralized !== undefined) {
                blockedCount.innerText =
                    event.total_neutralized;
            } else if (
                action === "BLOCK" ||
                action === "ISOLATE" ||
                action === "QUARANTINE"
            ) {
                const current =
                    Number(blockedCount.innerText) || 0;

                blockedCount.innerText =
                    current + 1;
            }
        }

        // ----------------------------------------------------
        // THREAT TABLE
        // ----------------------------------------------------

        const threatTable =
            document.getElementById("threat-table");

        if (!threatTable) {
            console.error("❌ threat-table not found");
            return;
        }

        const table =
            threatTable.querySelector("tbody");

        if (!table) {
            console.error(
                "❌ threat-table tbody not found"
            );
            return;
        }

        const row = table.insertRow(0);

        row.insertCell(0).innerText =
            valueOrDash(event.time);

        row.insertCell(1).innerText =
            valueOrDash(
                event.src_ip ||
                event.ip
            );

        row.insertCell(2).innerText =
            valueOrDash(
                event.attack ||
                event.prediction
            );

        const riskCell =
            row.insertCell(3);

        const riskClass =
            score >= 80
                ? "critical"
                : score >= 50
                    ? "high"
                    : "safe";

        riskCell.innerHTML =
            `<span class="event-badge ${riskClass}">
                ${Math.round(score)}/100
             </span>`;

        const actionCell =
            row.insertCell(4);

        actionCell.innerHTML =
            `<span class="status-chip">
                ${escapeHtml(action)}
             </span>`;

        const detailsCell =
            row.insertCell(5);

        const detailsButton =
            document.createElement("button");

        detailsButton.innerText =
            "🔍 Details";

        detailsButton.className =
            "ghost-button";

        detailsButton.onclick =
            function (clickEvent) {

                clickEvent.stopPropagation();

                showThreatDetails(event);
            };

        detailsCell.appendChild(detailsButton);

        if (score >= 80) {
            row.className = "threat-row-critical";
        }
        else if (score >= 50) {
            row.className = "threat-row-high";
        }
        else {
            row.className = "threat-row-safe";
        }

        if (table.rows.length > 20) {
            table.deleteRow(
                table.rows.length - 1
            );
        }

        // ----------------------------------------------------
        // PACKET CHART
        // ----------------------------------------------------

        if (packetChart) {

            packetChart.data.labels.push(
                event.time || ""
            );

            packetChart.data.datasets[0]
                .data
                .push(
                    event.packets ??
                    event.packet_count ??
                    0
                );

            if (
                packetChart.data.labels.length > 20
            ) {
                packetChart.data.labels.shift();

                packetChart.data.datasets[0]
                    .data
                    .shift();
            }

            packetChart.update();
        }

        updateAttackChart(event);
        updateRiskChart(event);

        // Optional legacy counter.
        const critical =
            document.getElementById("critical");

        if (
            critical &&
            score >= 80
        ) {
            const current =
                Number(critical.innerText) || 0;

            critical.innerText =
                current + 1;
        }
    }
);


// ============================================================
// ATTACK CHART
// ============================================================

function updateAttackChart(event) {

    const attack =
        String(
            event.attack ||
            event.prediction ||
            "NORMAL"
        ).toUpperCase();


    let index = 0;


    if (
        attack.includes("DDOS")
    ) {

        index = 2;

    }

    else if (
        attack.includes("SQL")
    ) {

        index = 1;

    }

    else if (
        attack.includes("MALWARE")
    ) {

        index = 3;

    }


    attackChart
        .data
        .datasets[0]
        .data[index]++;


    attackChart.update();

}


// ============================================================
// RISK CHART
// ============================================================

function updateRiskChart(event) {

    const score =
        Number(
            event.score ??
            event.risk_score ??
            0
        );


    let index = 0;


    if (score >= 80) {

        index = 3;

    }

    else if (score >= 50) {

        index = 2;

    }

    else if (score >= 20) {

        index = 1;

    }


    riskChart
        .data
        .datasets[0]
        .data[index]++;


    riskChart.update();

}


// ============================================================
// THREAT INVESTIGATION
// ============================================================

function showThreatDetails(event) {

    console.log("🔍 Opening Threat Investigation:", event);


    // ========================================================
    // NORMALIZE EVENT DATA
    // ========================================================

    const packet =
        event.packet ||
        event.packet_info ||
        event;


    const netflow =
        event.netflow ||
        event.features ||
        {};


    const guardian =
        event.guardian ||
        {};


    const intel =
        event.intel ||
        event.threat_intelligence ||
        {};


    const firewall =
        event.firewall ||
        {};


    const ai =
        event.ai ||
        {};


    const ml =
        event.ml ||
        {};


    const payload =
        packet.payload ||
        event.payload ||
        {};


    const flags =
        packet.flags ||
        packet.transport_flags ||
        {};


    // ========================================================
    // BASIC INFORMATION
    // ========================================================

    const prediction =
        event.prediction ||
        event.attack ||
        ai.attack ||
        "BENIGN";


    const confidence =
        Number(
            event.confidence ??
            guardian.confidence ??
            ai.confidence ??
            0
        );


    const riskScore =
        Number(
            event.risk_score ??
            event.score ??
            guardian.risk_score ??
            0
        );


    const action =
        event.action ||
        guardian.action ||
        firewall.action ||
        "MONITOR";


    const reason =
        event.reason ||
        guardian.reason ||
        "No investigation reason provided.";


    const time =
        event.time ||
        packet.timestamp ||
        packet.time ||
        "-";


    // ========================================================
    // NETWORK INFORMATION
    // ========================================================

    const srcIp =
        packet.src_ip ||
        packet.source_ip ||
        event.src_ip ||
        event.source_ip ||
        event.ip ||
        "-";


    const dstIp =
        packet.dst_ip ||
        packet.destination_ip ||
        event.dst_ip ||
        event.destination_ip ||
        "-";


    const srcPort =
        packet.src_port ||
        packet.source_port ||
        event.src_port ||
        event.source_port ||
        "-";


    const dstPort =
        packet.dst_port ||
        packet.destination_port ||
        event.dst_port ||
        event.destination_port ||
        "-";


    const protocol =
        packet.protocol ||
        packet.transport ||
        event.protocol ||
        event.transport ||
        "-";


    const packetSize =
        packet.packet_size ??
        packet.size ??
        event.packet_size ??
        "-";


    // ========================================================
    // NETFLOW VALUES
    // ========================================================

    const packetCount =
        netflow.packet_count ??
        netflow.packets ??
        "-";


    const packetsPerSecond =
        netflow.packets_per_second ??
        netflow.pps ??
        "-";


    const duration =
        netflow.duration ??
        netflow["Flow Duration"] ??
        "-";


    const bytesPerSecond =
        netflow.bytes_per_second ??
        netflow.bps ??
        netflow["Flow Bytes/s"] ??
        "-";


    const totalBytes =
        netflow.total_bytes ??
        netflow.bytes ??
        netflow["Total Length of Fwd Packets"] ??
        "-";


    const flowCount =
        netflow.flow_count ??
        "-";


    const avgPacketSize =
        netflow.avg_packet_size ??
        netflow["Average Packet Size"] ??
        "-";


    // ========================================================
    // THREAT INTELLIGENCE
    // ========================================================

    const reputation =
        intel.reputation ??
        "UNKNOWN";


    const knownThreat =
        intel.known_threat ??
        false;


    const country =
        intel.country ??
        "-";


    const isp =
        intel.isp ??
        "-";


    // ========================================================
    // FIREWALL
    // ========================================================

    const firewallStatus =
        firewall.status ||
        (
            String(action).toUpperCase() === "BLOCK"
                ? "BLOCKED"
                : "MONITORED"
        );


    const firewallRule =
        firewall.rule ||
        (
            String(action).toUpperCase() === "BLOCK"
                ? "BLOCK_SUSPICIOUS_TRAFFIC"
                : "MONITOR_TRAFFIC"
        );


    // ========================================================
    // SEVERITY
    // ========================================================

    let severity = "LOW";

    if (riskScore >= 80) {

        severity = "CRITICAL";

    }
    else if (riskScore >= 50) {

        severity = "HIGH";

    }
    else if (riskScore >= 20) {

        severity = "MEDIUM";

    }


    const severityClass =
        severity.toLowerCase();


    // ========================================================
    // CONFIDENCE NORMALIZATION
    // ========================================================

    let confidencePercent =
        confidence;


    if (
        confidencePercent > 0 &&
        confidencePercent <= 1
    ) {

        confidencePercent *= 100;

    }


    confidencePercent =
        Math.max(
            0,
            Math.min(
                100,
                confidencePercent
            )
        );


    // ========================================================
    // MODAL
    // ========================================================

    const existingModal =
        document.getElementById(
            "threatDetailsModal"
        );


    if (existingModal) {

        existingModal.remove();

    }


    const modal =
        document.createElement("div");


    modal.id =
        "threatDetailsModal";


    modal.innerHTML = `

        <div class="investigation-overlay">

            <div class="investigation-panel">


                <!-- ================================================= -->
                <!-- HEADER -->
                <!-- ================================================= -->

                <div class="investigation-header">

                    <div>

                        <div class="investigation-kicker">
                            SECURITY OPERATIONS CENTER
                        </div>

                        <h2>
                            🔍 Threat Investigation
                        </h2>

                        <p>
                            Evidence-driven investigation of
                            the detected network activity.
                        </p>

                    </div>


                    <div class="investigation-header-actions">

                        <span class="
                            investigation-severity
                            severity-${severityClass}
                        ">
                            ${escapeHtml(severity)}
                        </span>


                        <button
                            class="investigation-close"
                            onclick="closeThreatDetails()"
                        >
                            ✕
                        </button>

                    </div>

                </div>


                <!-- ================================================= -->
                <!-- SUMMARY -->
                <!-- ================================================= -->

                <div class="investigation-summary-grid">

                    <div class="investigation-summary-card">

                        <span>
                            AI PREDICTION
                        </span>

                        <strong>
                            ${escapeHtml(
                                String(prediction).toUpperCase()
                            )}
                        </strong>

                    </div>


                    <div class="investigation-summary-card">

                        <span>
                            AI CONFIDENCE
                        </span>

                        <strong>
                            ${Math.round(
                                confidencePercent
                            )}%
                        </strong>

                    </div>


                    <div class="investigation-summary-card">

                        <span>
                            RISK SCORE
                        </span>

                        <strong>
                            ${Math.round(
                                riskScore
                            )}/100
                        </strong>

                    </div>


                    <div class="investigation-summary-card">

                        <span>
                            DEFENDER ACTION
                        </span>

                        <strong>
                            ${escapeHtml(
                                String(action).toUpperCase()
                            )}
                        </strong>

                    </div>


                    <div class="investigation-summary-card">

                        <span>
                            DETECTION TIME
                        </span>

                        <strong>
                            ${escapeHtml(time)}
                        </strong>

                    </div>

                </div>


                <!-- ================================================= -->
                <!-- ATTACK INFORMATION -->
                <!-- ================================================= -->

                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            📡 Attack Information
                        </span>

                        <small>
                            NETWORK EVIDENCE
                        </small>

                    </div>


                    <div class="investigation-flow">

                        <div class="endpoint-card">

                            <span>
                                SOURCE
                            </span>

                            <strong>
                                ${escapeHtml(srcIp)}
                            </strong>

                            <small>
                                Port ${escapeHtml(srcPort)}
                            </small>

                        </div>


                        <div class="flow-arrow">
                            →
                        </div>


                        <div class="endpoint-card">

                            <span>
                                DESTINATION
                            </span>

                            <strong>
                                ${escapeHtml(dstIp)}
                            </strong>

                            <small>
                                Port ${escapeHtml(dstPort)}
                            </small>

                        </div>

                    </div>


                    <div class="investigation-data-grid">

                        ${investigationData(
                            "Protocol",
                            protocol
                        )}

                        ${investigationData(
                            "Packet Size",
                            packetSize + " B"
                        )}

                        ${investigationData(
                            "Source Port",
                            srcPort
                        )}

                        ${investigationData(
                            "Destination Port",
                            dstPort
                        )}

                        ${investigationData(
                            "Timestamp",
                            time
                        )}

                        ${investigationData(
                            "Threat Type",
                            String(prediction).toUpperCase()
                        )}

                    </div>

                </div>


                <!-- ================================================= -->
                <!-- AI INVESTIGATION -->
                <!-- ================================================= -->

                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            🤖 AI Investigation
                        </span>

                        <small>
                            MACHINE LEARNING EVIDENCE
                        </small>

                    </div>


                    <div class="ai-investigation-box">

                        <div class="ai-investigation-main">

                            <div class="ai-prediction-large">

                                ${escapeHtml(
                                    String(prediction).toUpperCase()
                                )}

                            </div>


                            <div class="confidence-container">

                                <div class="confidence-label">

                                    <span>
                                        Model Confidence
                                    </span>

                                    <strong>
                                        ${Math.round(
                                            confidencePercent
                                        )}%
                                    </strong>

                                </div>


                                <div class="confidence-track">

                                    <div
                                        class="confidence-fill"
                                        style="
                                            width:${Math.round(
                                                confidencePercent
                                            )}%;
                                        "
                                    ></div>

                                </div>

                            </div>

                        </div>


                        <div class="ai-reason">

                            <span>
                                DETECTION REASON
                            </span>

                            <p>
                                ${escapeHtml(reason)}
                            </p>

                        </div>

                    </div>


                    <div class="investigation-data-grid">

                        ${investigationData(
                            "AI Prediction",
                            prediction
                        )}

                        ${investigationData(
                            "AI Confidence",
                            Math.round(
                                confidencePercent
                            ) + "%"
                        )}

                        ${investigationData(
                            "ML Result",
                            JSON.stringify(
                                ml
                            )
                        )}

                        ${investigationData(
                            "Risk Score",
                            Math.round(
                                riskScore
                            ) + "/100"
                        )}

                    </div>

                </div>


                <!-- ================================================= -->
                <!-- BEHAVIORAL EVIDENCE -->
                <!-- ================================================= -->

                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            📊 Behavioral Evidence
                        </span>

                        <small>
                            NETFLOW ANALYSIS
                        </small>

                    </div>


                    <div class="investigation-data-grid">

                        ${investigationData(
                            "Packet Count",
                            packetCount
                        )}

                        ${investigationData(
                            "Packets / Second",
                            packetsPerSecond
                        )}

                        ${investigationData(
                            "Duration",
                            duration
                        )}

                        ${investigationData(
                            "Bytes / Second",
                            bytesPerSecond
                        )}

                        ${investigationData(
                            "Total Bytes",
                            totalBytes
                        )}

                        ${investigationData(
                            "Flow Count",
                            flowCount
                        )}

                        ${investigationData(
                            "Average Packet Size",
                            avgPacketSize
                        )}

                    </div>

                </div>


                <!-- ================================================= -->
                <!-- THREAT INTELLIGENCE -->
                <!-- ================================================= -->

                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            🌐 Threat Intelligence
                        </span>

                        <small>
                            REPUTATION & CONTEXT
                        </small>

                    </div>


                    <div class="investigation-data-grid">

                        ${investigationData(
                            "IP Reputation",
                            reputation
                        )}

                        ${investigationData(
                            "Known Threat",
                            knownThreat
                                ? "YES"
                                : "NO"
                        )}

                        ${investigationData(
                            "Country",
                            country
                        )}

                        ${investigationData(
                            "ISP",
                            isp
                        )}

                    </div>

                </div>


                <!-- ================================================= -->
                <!-- DEFENDER RESPONSE -->
                <!-- ================================================= -->

                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            🛡️ Defender Response
                        </span>

                        <small>
                            GUARDIAN + FIREWALL
                        </small>

                    </div>


                    <div class="response-grid">

                        <div class="response-card">

                            <span>
                                GUARDIAN DECISION
                            </span>

                            <strong>
                                ${escapeHtml(
                                    String(
                                        guardian.action ||
                                        action
                                    ).toUpperCase()
                                )}
                            </strong>

                            <p>
                                ${escapeHtml(
                                    guardian.reason ||
                                    reason
                                )}
                            </p>

                        </div>


                        <div class="response-card">

                            <span>
                                FIREWALL STATUS
                            </span>

                            <strong>
                                ${escapeHtml(
                                    String(
                                        firewallStatus
                                    ).toUpperCase()
                                )}
                            </strong>

                            <p>
                                Rule:
                                ${escapeHtml(
                                    firewallRule
                                )}
                            </p>

                        </div>

                    </div>

                </div>


                <!-- ================================================= -->
                <!-- INVESTIGATION TIMELINE -->
                <!-- ================================================= -->

                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            🕒 Investigation Timeline
                        </span>

                        <small>
                            EVENT PROCESSING
                        </small>

                    </div>


                    <div class="investigation-timeline">

                        ${timelineItem(
                            "01",
                            "Packet Captured",
                            "Network packet observed by the capture engine."
                        )}

                        ${timelineItem(
                            "02",
                            "Flow Features Extracted",
                            "Packet and flow characteristics were converted into detection features."
                        )}

                        ${timelineItem(
                            "03",
                            "AI Classification",
                            "The AI detection engine evaluated the observed behavior."
                        )}

                        ${timelineItem(
                            "04",
                            "Risk Assessment",
                            "Threat score calculated from the observed features."
                        )}

                        ${timelineItem(
                            "05",
                            "Guardian Decision",
                            "Guardian Bot selected the appropriate defensive response."
                        )}

                        ${timelineItem(
                            "06",
                            "Defender Response",
                            String(action).toUpperCase() +
                            " action recorded for this event."
                        )}

                    </div>

                </div>


                <!-- ================================================= -->
                <!-- RAW SECURITY EVENT -->
                <!-- ================================================= -->

                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            🧾 Raw Security Event
                        </span>

                        <button
                            class="raw-event-toggle"
                            onclick="toggleRawSecurityEvent()"
                        >
                            SHOW / HIDE
                        </button>

                    </div>


                    <pre
                        id="rawSecurityEvent"
                        class="raw-security-event"
                    >${escapeHtml(
                        JSON.stringify(
                            event,
                            null,
                            2
                        )
                    )}</pre>

                </div>


                <!-- ================================================= -->
                <!-- FINAL STATUS -->
                <!-- ================================================= -->

                <div class="
                    investigation-final
                    ${
                        [
                            "BLOCK",
                            "ISOLATE",
                            "QUARANTINE"
                        ].includes(
                            String(action).toUpperCase()
                        )
                            ? "final-protected"
                            : "final-monitor"
                    }
                ">

                    <div>

                        <strong>

                            ${
                                [
                                    "BLOCK",
                                    "ISOLATE",
                                    "QUARANTINE"
                                ].includes(
                                    String(action).toUpperCase()
                                )
                                    ? "🚫 THREAT CONTAINED"
                                    : "⚠️ THREAT UNDER MONITORING"
                            }

                        </strong>


                        <span>

                            ${
                                [
                                    "BLOCK",
                                    "ISOLATE",
                                    "QUARANTINE"
                                ].includes(
                                    String(action).toUpperCase()
                                )
                                    ? "Guardian and defensive controls responded to this event."
                                    : "The system is monitoring this activity for further evidence."
                            }

                        </span>

                    </div>


                    <button
                        class="investigation-close-bottom"
                        onclick="closeThreatDetails()"
                    >
                        CLOSE INVESTIGATION
                    </button>

                </div>

            </div>

        </div>

    `;


    document.body.appendChild(
        modal
    );

}


// ============================================================
// INVESTIGATION DATA CARD
// ============================================================

function investigationData(
    label,
    value
) {

    return `

        <div class="investigation-data-card">

            <span>
                ${escapeHtml(label)}
            </span>

            <strong>
                ${escapeHtml(
                    valueOrDash(value)
                )}
            </strong>

        </div>

    `;

}


// ============================================================
// TIMELINE ITEM
// ============================================================

function timelineItem(
    number,
    title,
    description
) {

    return `

        <div class="timeline-item">

            <div class="timeline-number">
                ${number}
            </div>

            <div class="timeline-content">

                <strong>
                    ${escapeHtml(title)}
                </strong>

                <p>
                    ${escapeHtml(description)}
                </p>

            </div>

        </div>

    `;

}


// ============================================================
// RAW EVENT TOGGLE
// ============================================================

function toggleRawSecurityEvent() {

    const raw =
        document.getElementById(
            "rawSecurityEvent"
        );


    if (!raw) {
        return;
    }


    if (
        raw.style.display === "none"
    ) {

        raw.style.display =
            "block";

    }
    else {

        raw.style.display =
            "none";

    }

}


// ============================================================
// CLOSE INVESTIGATION
// ============================================================

function closeThreatDetails() {

    const modal =
        document.getElementById(
            "threatDetailsModal"
        );


    if (modal) {

        modal.remove();

    }

}


// ============================================================
// ESC KEY
// ============================================================

document.addEventListener(
    "keydown",
    function (event) {

        if (
            event.key === "Escape"
        ) {

            closeThreatDetails();

        }

    }
);


// ============================================================
// TRAFFIC DETAILS
// ============================================================

function showTrafficDetails(packet) {

    const event = {

        packet: packet,

        time: packet.time,

        src_ip: packet.src_ip,

        dst_ip: packet.dst_ip,

        src_port: packet.src_port,

        dst_port: packet.dst_port,

        protocol: packet.protocol,

        packet_size: packet.packet_size,

        packet_id: packet.packet_id,

        payload: packet.payload,

        netflow: packet.netflow

    };


    showThreatDetails(event);

}


// ============================================================
// FLAG
// ============================================================

function createFlag(
    name,
    value
) {

    const active =
        Number(value) > 0;


    return `

        <div class="col-2">

            <div
                class="
                    p-2
                    rounded
                    ${
                        active
                            ? "bg-danger"
                            : "bg-secondary"
                    }
                "
            >

                <strong>
                    ${name}
                </strong>

                <br>

                ${active ? value : 0}

            </div>

        </div>

    `;

}


// ============================================================
// NETFLOW FEATURE ROW
// ============================================================

function featureRow(
    name,
    value
) {

    let displayValue =
        valueOrDash(value);


    if (
        typeof value === "number"
    ) {

        displayValue =
            Number(value).toFixed(2);

    }


    return `

        <div
            class="
                row
                border-bottom
                border-secondary
                py-2
            "
        >

            <div class="col-md-7">

                ${escapeHtml(name)}

            </div>

            <div class="col-md-5 text-info">

                ${escapeHtml(
                    String(displayValue)
                )}

            </div>

        </div>

    `;

}


// ============================================================
// ESCAPE HTML
// ============================================================

function escapeHtml(text) {

    return String(text)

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


// ============================================================
// CLOSE DETAILS
// ============================================================

function closeThreatDetails() {

    const modal =
        document.getElementById(
            "threatDetailsModal"
        );


    if (modal) {

        modal.remove();

    }

}


// ============================================================
// ESC KEY CLOSE
// ============================================================

document.addEventListener(
    "keydown",
    function (event) {

        if (
            event.key === "Escape"
        ) {

            closeThreatDetails();

        }

    }
);