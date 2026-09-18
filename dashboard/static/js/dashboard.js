// ============================================================
// CYBER AI SOC DASHBOARD
// COMPLETE DASHBOARD JAVASCRIPT
// ============================================================

const socket = io();

console.log("🛡️ CYBER AI SOC Dashboard Loaded");


// ============================================================
// GLOBAL STATE
// ============================================================

let latestThreatEvent = null;
let latestTrafficEvent = null;

let dashboardPacketCount = 0;
let dashboardThreatCount = 0;
let dashboardNeutralizedCount = 0;

const processedPacketIds = new Set();
const processedSecurityEventIds = new Set();

const MAX_TRAFFIC_ROWS = 25;
const MAX_THREAT_ROWS = 20;


// ============================================================
// SOCKET CONNECTION
// ============================================================

socket.on("connect", function () {

    console.log("✅ Connected to Socket.IO");

});


socket.on("disconnect", function () {

    console.log("❌ Disconnected from Socket.IO");

});


socket.onAny(function (event, data) {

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
// ESCAPE HTML
// ============================================================

function escapeHtml(value) {

    return String(value ?? "")

        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");

}


// ============================================================
// NORMALIZE TRAFFIC EVENT
// ============================================================

function normalizeTrafficEvent(data) {

    if (!data) {

        return null;

    }

    const packet =
        data.packet ||
        data.packet_info ||
        data;

    return {

        ...data,

        time:
            data.time ||
            data.timestamp ||
            packet.time ||
            packet.timestamp ||
            new Date().toLocaleTimeString(),

        timestamp:
            data.timestamp ||
            packet.timestamp ||
            data.time ||
            new Date().toISOString(),

        src_ip:
            data.src_ip ||
            data.source_ip ||
            packet.src_ip ||
            packet.source_ip ||
            "-",

        dst_ip:
            data.dst_ip ||
            data.destination_ip ||
            packet.dst_ip ||
            packet.destination_ip ||
            "-",

        src_port:
            data.src_port ??
            data.source_port ??
            packet.src_port ??
            packet.source_port ??
            "-",

        dst_port:
            data.dst_port ??
            data.destination_port ??
            packet.dst_port ??
            packet.destination_port ??
            "-",

        protocol:
            data.protocol ||
            data.transport ||
            packet.protocol ||
            packet.transport ||
            "-",

        packet_size:
            data.packet_size ??
            data.size ??
            packet.packet_size ??
            packet.size ??
            "-",

        packet_id:
            data.packet_id ||
            packet.packet_id ||
            data.event_id ||
            null,

        flow:
            data.flow ||
            data.netflow ||
            packet.flow ||
            packet.netflow ||
            {}

    };

}


// ============================================================
// PACKET KEY
// ============================================================

function getPacketKey(event) {

    if (!event) {

        return null;

    }

    if (event.packet_id) {

        return String(event.packet_id);

    }

    if (event.event_id) {

        return `event:${String(event.event_id)}`;

    }

    return [

        event.timestamp ||
        event.time ||
        "",

        event.src_ip ||
        "",

        event.src_port ||
        "",

        event.dst_ip ||
        "",

        event.dst_port ||
        "",

        event.protocol ||
        "",

        event.packet_size ||
        ""

    ].join("|");

}


// ============================================================
// PACKET DUPLICATE CHECK
// ============================================================

function isDuplicatePacket(event) {

    const key =
        getPacketKey(event);

    if (!key) {

        return false;

    }

    if (
        processedPacketIds.has(key)
    ) {

        return true;

    }

    processedPacketIds.add(key);

    if (
        processedPacketIds.size > 5000
    ) {

        const firstKey =
            processedPacketIds
                .values()
                .next()
                .value;

        processedPacketIds.delete(
            firstKey
        );

    }

    return false;

}


// ============================================================
// SECURITY EVENT KEY
// ============================================================

function getSecurityEventKey(event) {

    if (!event) {

        return null;

    }

    const eventId =
        event.event_id ||
        event.eventId ||
        event.security_event_id ||
        event.id;

    if (eventId) {

        return `event:${String(eventId)}`;

    }

    const packetId =
        event.packet_id ||
        event.packet?.packet_id;

    if (packetId) {

        return `packet:${String(packetId)}`;

    }

    return [

        event.timestamp ||
        event.time ||
        "",

        event.src_ip ||
        event.source_ip ||
        event.packet?.src_ip ||
        "",

        event.dst_ip ||
        event.destination_ip ||
        event.packet?.dst_ip ||
        "",

        getAttackName(event),

        getRiskScore(event)

    ].join("|");

}


// ============================================================
// ATTACK NAME
// ============================================================

function getAttackName(event) {

    if (!event) {

        return "BENIGN";

    }


    // ========================================================
    // FINAL BACKEND DECISION HAS HIGHEST PRIORITY
    // ========================================================

    if (
        event.attack !== undefined &&
        event.attack !== null &&
        String(event.attack).trim() !== ""
    ) {

        return String(
            event.attack
        )
        .trim()
        .toUpperCase();

    }


    // ========================================================
    // ONLY FALL BACK IF FINAL ATTACK IS NOT PROVIDED
    // ========================================================

    const fallbackAttack =
        event.prediction ??
        event.ai?.prediction ??
        event.guardian?.prediction ??
        event.classification ??
        event.threat_type ??
        "BENIGN";


    return String(
        fallbackAttack
    )
    .trim()
    .toUpperCase();

}


// ============================================================
// BENIGN CHECK
// ============================================================

function isBenignAttack(attack) {

    const normalized =
        String(
            attack
        )
        .trim()
        .toUpperCase();

    return (

        normalized === "BENIGN" ||

        normalized === "NORMAL" ||

        normalized === "NONE" ||

        normalized === "NO THREAT" ||

        normalized === "SAFE"

    );

}


// ============================================================
// RISK SCORE
// ============================================================

function getRiskScore(event) {

    if (!event) {

        return 0;

    }

    let score =
        Number(

            event.risk_score ??

            event.score ??

            event.riskScore ??

            event.guardian?.risk_score ??

            event.ai?.risk_score ??

            event.ml?.risk_score ??

            0

        );

    if (
        Number.isNaN(score)
    ) {

        score = 0;

    }

    return Math.max(
        0,
        Math.min(
            100,
            score
        )
    );

}


// ============================================================
// CONFIDENCE
// ============================================================

function getConfidence(event) {

    if (!event) {

        return 0;

    }

    let confidence =
        Number(

            event.confidence ??

            event.ai?.confidence ??

            event.guardian?.confidence ??

            event.ml?.confidence ??

            0

        );

    if (
        Number.isNaN(confidence)
    ) {

        confidence = 0;

    }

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


// ============================================================
// ACTION
// ============================================================

function getAction(event) {

    if (!event) {

        return "MONITOR";

    }

    return String(

        event.action ||

        event.guardian?.action ||

        event.firewall?.action ||

        event.defender?.action ||

        "MONITOR"

    )
    .trim()
    .toUpperCase();

}


// ============================================================
// RISK LEVEL
// ============================================================

function getRiskLevel(event) {

    const score =
        getRiskScore(event);

    const suppliedRisk =
        String(

            event?.risk ||

            event?.severity ||

            event?.risk_level ||

            event?.riskLevel ||

            event?.ai?.risk ||

            ""

        )
        .trim()
        .toUpperCase();

    if (suppliedRisk) {

        return suppliedRisk;

    }

    if (
        score >= 80
    ) {

        return "CRITICAL";

    }

    if (
        score >= 60
    ) {

        return "HIGH";

    }

    if (
        score >= 30
    ) {

        return "MEDIUM";

    }

    return "LOW";

}


// ============================================================
// MODEL
// ============================================================

function getModelName(event) {

    if (!event) {

        return "HYBRID AI";

    }

    return (

        event.model ||

        event.ai?.model ||

        event.ml?.model ||

        event.guardian?.model ||

        "HYBRID AI"

    );

}


// ============================================================
// INITIALIZE COUNTERS FROM HTML
// ============================================================

function initializeDashboardCountersFromDOM() {

    const packetElement =
        document.getElementById(
            "packet-count"
        );

    const threatElement =
        document.getElementById(
            "threat-count"
        );

    const blockedElement =
        document.getElementById(
            "blocked-count"
        );


    function parseValue(
        element,
        fallback
    ) {

        if (!element) {

            return fallback;

        }

        const text =
            String(
                element.innerText ||
                element.textContent ||
                ""
            );

        const number =
            parseInt(
                text.replace(
                    /[^0-9]/g,
                    ""
                ),
                10
            );

        return Number.isFinite(
            number
        )
            ? number
            : fallback;

    }


    dashboardPacketCount =
        parseValue(
            packetElement,
            0
        );


    dashboardThreatCount =
        parseValue(
            threatElement,
            0
        );


    dashboardNeutralizedCount =
        parseValue(
            blockedElement,
            0
        );


    if (packetElement) {

        packetElement.innerText =
            dashboardPacketCount;

    }


    if (threatElement) {

        threatElement.innerText =
            dashboardThreatCount;

    }


    if (blockedElement) {

        blockedElement.innerText =
            dashboardNeutralizedCount;

    }


    console.log(
        "📊 Dashboard counters synchronized:",
        {

            packets:
                dashboardPacketCount,

            threats:
                dashboardThreatCount,

            neutralized:
                dashboardNeutralizedCount

        }
    );

}


// ============================================================
// PACKET COUNTER
// ============================================================

function incrementPacketCounter() {

    dashboardPacketCount += 1;

    const element =
        document.getElementById(
            "packet-count"
        );

    if (element) {

        element.innerText =
            dashboardPacketCount;

    }

}


// ============================================================
// PACKET CHART
// ============================================================

const packetCtx =
    document.getElementById(
        "packetChart"
    );

let packetChart = null;


if (
    packetCtx &&
    typeof Chart !== "undefined"
) {

    packetChart =
        new Chart(
            packetCtx,
            {

                type: "line",

                data: {

                    labels: [],

                    datasets: [{

                        label: "Packets",

                        data: [],

                        borderColor:
                            "#00FFFF",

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

            }
        );

}


// ============================================================
// UPDATE PACKET CHART
// ============================================================

function updatePacketChart(event) {

    if (!packetChart) {

        return;

    }

    packetChart.data.labels.push(

        event.time ||
        event.timestamp ||
        new Date().toLocaleTimeString()

    );

    packetChart.data.datasets[0]
        .data
        .push(
            dashboardPacketCount
        );

    while (
        packetChart.data.labels.length > 20
    ) {

        packetChart.data.labels.shift();

        packetChart.data.datasets[0]
            .data
            .shift();

    }

    packetChart.update("none");

}


// ============================================================
// ATTACK CHART
// ============================================================

const attackCtx =
    document.getElementById(
        "attackChart"
    );

let attackChart = null;


if (
    attackCtx &&
    typeof Chart !== "undefined"
) {

    attackChart =
        new Chart(
            attackCtx,
            {

                type: "pie",

                data: {

                    labels: [

                        "Normal",
                        "SQL",
                        "DDoS",
                        "Malware",
                        "Port Scan",
                        "Brute Force",
                        "DNS Tunnel"

                    ],

                    datasets: [{

                        data: [

                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0

                        ]

                    }]

                },

                options: {

                    responsive: true,

                    animation: false

                }

            }
        );

}


// ============================================================
// UPDATE ATTACK CHART
// ============================================================

function updateAttackChart(event) {

    if (
        !attackChart ||
        !event
    ) {

        return;

    }

    const attack =
        getAttackName(event);

    let index = 0;


    if (
        attack.includes("SQL")
    ) {

        index = 1;

    }

    else if (
        attack.includes("DDOS")
    ) {

        index = 2;

    }

    else if (
        attack.includes("MALWARE") ||
        attack.includes("KNOWN THREAT")
    ) {

        index = 3;

    }

    else if (
        attack.includes("PORT SCAN") ||
        attack.includes("PORTSCAN")
    ) {

        index = 4;

    }

    else if (
        attack.includes("BRUTE FORCE") ||
        attack.includes("BRUTEFORCE")
    ) {

        index = 5;

    }

    else if (
        attack.includes("DNS")
    ) {

        index = 6;

    }


    attackChart
        .data
        .datasets[0]
        .data[index] += 1;

    attackChart.update("none");

}


// ============================================================
// RISK CHART
// ============================================================

const riskCtx =
    document.getElementById(
        "riskChart"
    );

let riskChart = null;


if (
    riskCtx &&
    typeof Chart !== "undefined"
) {

    riskChart =
        new Chart(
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

                    animation: false,

                    scales: {

                        y: {

                            beginAtZero: true

                        }

                    }

                }

            }
        );

}


// ============================================================
// UPDATE RISK CHART
// ============================================================

function updateRiskChart(event) {

    if (
        !riskChart ||
        !event
    ) {

        return;

    }

    const score =
        getRiskScore(event);

    let index = 0;


    if (
        score >= 80
    ) {

        index = 3;

    }

    else if (
        score >= 60
    ) {

        index = 2;

    }

    else if (
        score >= 30
    ) {

        index = 1;

    }


    riskChart
        .data
        .datasets[0]
        .data[index] += 1;

    riskChart.update("none");

}


// ============================================================
// AI THREAT ENGINE
// ============================================================

function updateAIThreatEngine(event) {

    if (!event) {

        return;

    }


    const prediction =
        getAttackName(event);

    const score =
        getRiskScore(event);

    const confidence =
        getConfidence(event);

    const risk =
        getRiskLevel(event);

    const action =
        getAction(event);

    const model =
        getModelName(event);


    // --------------------------------------------------------
    // PREDICTION
    // --------------------------------------------------------

    const predictionElements = [

        document.getElementById(
            "ai-prediction"
        ),

        document.getElementById(
            "ai-threat-prediction"
        ),

        document.getElementById(
            "prediction"
        ),

        document.querySelector(
            "[data-ai-prediction]"
        )

    ].filter(Boolean);


    predictionElements.forEach(
        function (element) {

            element.textContent =
                String(
                    prediction
                ).toUpperCase();

        }
    );


    // --------------------------------------------------------
    // CONFIDENCE
    // --------------------------------------------------------

    const confidenceElements = [

        document.getElementById(
            "ai-confidence"
        ),

        document.getElementById(
            "ai-threat-confidence"
        ),

        document.getElementById(
            "confidence"
        ),

        document.querySelector(
            "[data-ai-confidence]"
        )

    ].filter(Boolean);


    confidenceElements.forEach(
        function (element) {

            element.textContent =
                `${Math.round(
                    confidence
                )}%`;

        }
    );


    // --------------------------------------------------------
    // CONFIDENCE BAR
    // --------------------------------------------------------

    const confidenceBars = [

        document.getElementById(
            "ai-confidence-bar"
        ),

        document.getElementById(
            "confidence-fill"
        ),

        document.querySelector(
            "[data-ai-confidence-bar]"
        )

    ].filter(Boolean);


    confidenceBars.forEach(
        function (element) {

            element.style.width =
                `${Math.round(
                    confidence
                )}%`;

        }
    );


    // --------------------------------------------------------
    // RISK
    // --------------------------------------------------------

    const riskElements = [

        document.getElementById(
            "ai-risk"
        ),

        document.getElementById(
            "ai-risk-level"
        ),

        document.querySelector(
            "[data-ai-risk]"
        )

    ].filter(Boolean);


    riskElements.forEach(
        function (element) {

            element.textContent =
                risk;

        }
    );


    // --------------------------------------------------------
    // ACTION
    // --------------------------------------------------------

    const actionElements = [

        document.getElementById(
            "ai-action"
        ),

        document.getElementById(
            "ai-threat-action"
        ),

        document.querySelector(
            "[data-ai-action]"
        )

    ].filter(Boolean);


    actionElements.forEach(
        function (element) {

            element.textContent =
                action;

        }
    );


    // --------------------------------------------------------
    // MODEL
    // --------------------------------------------------------

    const modelElements = [

        document.getElementById(
            "ai-model"
        ),

        document.getElementById(
            "ai-threat-model"
        ),

        document.querySelector(
            "[data-ai-model]"
        )

    ].filter(Boolean);


    modelElements.forEach(
        function (element) {

            element.textContent =
                String(
                    model
                ).toUpperCase();

        }
    );


    // --------------------------------------------------------
    // RISK SCORE
    // --------------------------------------------------------

    const scoreElements = [

        document.getElementById(
            "ai-risk-score"
        ),

        document.getElementById(
            "risk-score"
        ),

        document.querySelector(
            "[data-ai-risk-score]"
        )

    ].filter(Boolean);


    scoreElements.forEach(
        function (element) {

            element.textContent =
                `${Math.round(
                    score
                )}/100`;

        }
    );


    console.log(
        "🤖 AI THREAT ENGINE UPDATED:",
        {

            prediction:
                prediction,

            confidence:
                Math.round(
                    confidence
                ),

            risk:
                risk,

            score:
                Math.round(
                    score
                ),

            action:
                action,

            model:
                model

        }
    );

}


// ============================================================
// RENDER LIVE TRAFFIC ROW
// ============================================================

function renderTrafficRow(data) {

    if (!data) {

        console.warn(
            "⚠️ Empty traffic event"
        );

        return;

    }


    let trafficTable =
        document.getElementById(
            "traffic-table"
        );


    if (!trafficTable) {

        trafficTable =
            document.getElementById(
                "active-threat-table"
            );

    }


    if (!trafficTable) {

        trafficTable =
            document.querySelector(
                ".active-threat-stream table"
            );

    }


    if (!trafficTable) {

        trafficTable =
            document.querySelector(
                "table"
            );

    }


    if (!trafficTable) {

        console.error(
            "❌ Traffic table not found"
        );

        return;

    }


    let tbody =
        trafficTable.querySelector(
            "tbody"
        );


    if (!tbody) {

        tbody =
            document.createElement(
                "tbody"
            );

        trafficTable.appendChild(
            tbody
        );

    }


    const row =
        document.createElement(
            "tr"
        );


    const timeCell =
        document.createElement(
            "td"
        );

    timeCell.textContent =
        valueOrDash(
            data.time ||
            data.timestamp
        );


    const sourceCell =
        document.createElement(
            "td"
        );

    sourceCell.textContent =
        valueOrDash(
            data.src_ip ||
            data.source_ip ||
            data.source ||
            data.ip
        );


    const destinationCell =
        document.createElement(
            "td"
        );

    destinationCell.textContent =
        valueOrDash(
            data.dst_ip ||
            data.destination_ip ||
            data.destination
        );


    const protocolCell =
        document.createElement(
            "td"
        );

    protocolCell.textContent =
        String(
            valueOrDash(
                data.protocol
            )
        ).toUpperCase();


    const portCell =
        document.createElement(
            "td"
        );


    let port = "-";


    if (
        data.dst_port !== undefined &&
        data.dst_port !== null &&
        data.dst_port !== "" &&
        data.dst_port !== "-"
    ) {

        port =
            data.dst_port;

    }

    else if (
        data.src_port !== undefined &&
        data.src_port !== null &&
        data.src_port !== "" &&
        data.src_port !== "-"
    ) {

        port =
            data.src_port;

    }


    portCell.textContent =
        port;


    const sizeCell =
        document.createElement(
            "td"
        );


    const size =
        data.packet_size ??
        data.size ??
        data.length;


    sizeCell.textContent =
        (
            size !== undefined &&
            size !== null &&
            size !== "" &&
            size !== "-"
        )
            ? `${size} B`
            : "-";


    const statusCell =
        document.createElement(
            "td"
        );


    const statusBadge =
        document.createElement(
            "span"
        );


    const attack =
        getAttackName(data);


    const status =
        data.status ||
        (
            isBenignAttack(
                attack
            )
                ? "MONITORED"
                : "DETECTED"
        );


    statusBadge.className =
        "traffic-status";


    statusBadge.textContent =
        String(
            status
        ).toUpperCase();


    statusCell.appendChild(
        statusBadge
    );


    row.appendChild(
        timeCell
    );

    row.appendChild(
        sourceCell
    );

    row.appendChild(
        destinationCell
    );

    row.appendChild(
        protocolCell
    );

    row.appendChild(
        portCell
    );

    row.appendChild(
        sizeCell
    );

    row.appendChild(
        statusCell
    );


    row.style.cursor =
        "pointer";


    row.addEventListener(
        "click",
        function () {

            showTrafficDetails(
                data
            );

        }
    );


    tbody.insertBefore(
        row,
        tbody.firstChild
    );


    while (
        tbody.rows.length >
        MAX_TRAFFIC_ROWS
    ) {

        tbody.deleteRow(
            tbody.rows.length - 1
        );

    }

}


// ============================================================
// PROCESS TRAFFIC EVENT
// ============================================================

function processTrafficEvent(data) {

    const event =
        normalizeTrafficEvent(
            data
        );


    if (!event) {

        return;

    }


    if (
        isDuplicatePacket(event)
    ) {

        console.log(
            "↩️ Duplicate packet ignored"
        );

        return;

    }


    latestTrafficEvent =
        event;


    incrementPacketCounter();

    renderTrafficRow(
        event
    );

    updatePacketChart(
        event
    );


    // If AI data is attached to the traffic event,
    // update the AI panel too.

    if (
        event.prediction ||
        event.attack ||
        event.ai ||
        event.guardian
    ) {

        updateAIThreatEngine(
            event
        );

    }

}


// ============================================================
// TRAFFIC EVENTS
// ============================================================

socket.on(
    "traffic",
    function (data) {

        console.log(
            "📡 LIVE TRAFFIC EVENT:",
            data
        );

        processTrafficEvent(
            data
        );

    }
);


socket.on(
    "traffic_event",
    function (data) {

        console.log(
            "📡 TRAFFIC EVENT:",
            data
        );

        processTrafficEvent(
            data
        );

    }
);


// ============================================================
// THREAT TABLE
// ============================================================

function renderThreatRow(event) {

    if (!event) {

        return;

    }


    const threatTable =
        document.getElementById(
            "threat-table"
        );


    if (!threatTable) {

        console.error(
            "❌ threat-table not found"
        );

        return;

    }


    let tbody =
        threatTable.querySelector(
            "tbody"
        );


    if (!tbody) {

        tbody =
            document.createElement(
                "tbody"
            );

        threatTable.appendChild(
            tbody
        );

    }


    const attack =
        getAttackName(event);


    if (
        isBenignAttack(
            attack
        )
    ) {

        return;

    }


    const score =
        getRiskScore(event);


    const action =
        getAction(event);


    const time =
        event.time ||
        event.timestamp ||
        event.packet?.timestamp ||
        "-";


    const source =
        event.src_ip ||
        event.source_ip ||
        event.ip ||
        event.packet?.src_ip ||
        "-";


    const eventKey =
        getSecurityEventKey(
            event
        );


    const existing =
        Array.from(
            tbody.rows
        )
        .some(
            function (row) {

                return (
                    row.dataset.eventKey ===
                    String(eventKey)
                );

            }
        );


    if (existing) {

        console.log(
            "↩️ Duplicate threat row ignored"
        );

        return;

    }


    const row =
        tbody.insertRow(
            0
        );


    row.dataset.eventKey =
        String(eventKey);


    row.style.cursor =
        "pointer";


    const timeCell =
        row.insertCell(
            0
        );

    timeCell.textContent =
        String(time);


    const sourceCell =
        row.insertCell(
            1
        );

    sourceCell.textContent =
        String(source);


    const attackCell =
        row.insertCell(
            2
        );

    attackCell.textContent =
        String(attack);


    const riskCell =
        row.insertCell(
            3
        );


    let riskClass =
        "safe";


    if (
        score >= 80
    ) {

        riskClass =
            "critical";

    }

    else if (
        score >= 50
    ) {

        riskClass =
            "high";

    }


    const riskBadge =
        document.createElement(
            "span"
        );


    riskBadge.className =
        `event-badge ${riskClass}`;


    riskBadge.textContent =
        `${Math.round(score)}/100`;


    riskCell.appendChild(
        riskBadge
    );


    const actionCell =
        row.insertCell(
            4
        );


    const actionBadge =
        document.createElement(
            "span"
        );


    actionBadge.className =
        "status-chip";


    actionBadge.textContent =
        String(
            action
        ).toUpperCase();


    actionCell.appendChild(
        actionBadge
    );


    const detailsCell =
        row.insertCell(
            5
        );


    const detailsButton =
        document.createElement(
            "button"
        );


    detailsButton.type =
        "button";


    detailsButton.className =
        "ghost-button";


    detailsButton.textContent =
        "🔍 Details";


    detailsButton.addEventListener(
        "click",
        function (clickEvent) {

            clickEvent.preventDefault();

            clickEvent.stopPropagation();

            showThreatDetails(
                event
            );

        }
    );


    detailsCell.appendChild(
        detailsButton
    );


    row.addEventListener(
        "click",
        function () {

            showThreatDetails(
                event
            );

        }
    );


    if (
        score >= 80
    ) {

        row.className =
            "threat-row-critical";

    }

    else if (
        score >= 50
    ) {

        row.className =
            "threat-row-high";

    }

    else {

        row.className =
            "threat-row-safe";

    }


    while (
        tbody.rows.length >
        MAX_THREAT_ROWS
    ) {

        tbody.deleteRow(
            tbody.rows.length - 1
        );

    }


    console.log(
        "✅ THREAT ROW ADDED:",
        {

            attack:
                attack,

            score:
                score,

            action:
                action

        }
    );

}


// ============================================================
// SECURITY EVENT
// ============================================================

socket.on(
    "security_event",
    function (event) {

        console.log(
            "🚨 SECURITY EVENT:",
            event
        );


        if (!event) {

            return;

        }


        latestThreatEvent =
            event;


        // ----------------------------------------------------
        // ALWAYS UPDATE AI ENGINE
        // ----------------------------------------------------

        updateAIThreatEngine(
            event
        );


        // ----------------------------------------------------
        // DUPLICATE EVENT PROTECTION
        // ----------------------------------------------------

        const eventKey =
            getSecurityEventKey(
                event
            );


        if (
            eventKey &&
            processedSecurityEventIds.has(
                eventKey
            )
        ) {

            console.log(
                "↩️ Duplicate security event ignored:",
                eventKey
            );

            return;

        }


        if (
            eventKey
        ) {

            processedSecurityEventIds.add(
                eventKey
            );

        }


        if (
            processedSecurityEventIds.size >
            5000
        ) {

            const firstKey =
                processedSecurityEventIds
                    .values()
                    .next()
                    .value;

            processedSecurityEventIds.delete(
                firstKey
            );

        }


        // ----------------------------------------------------
        // CLASSIFICATION
        // ----------------------------------------------------

        const attack =
            getAttackName(
                event
            );
        console.log(
            "🧠 FINAL FRONTEND ATTACK:",
     attack
    );


        const isThreat =
            !isBenignAttack(
                attack
            );


        // ----------------------------------------------------
        // THREAT COUNTER
        // ----------------------------------------------------
        // The backend sends the authoritative cumulative
        // threat count with every security event.

        const backendThreatCount =
            Number(
                event.threats
            );

        if (
            Number.isFinite(
                backendThreatCount
            ) &&
            backendThreatCount > dashboardThreatCount
        ) {

            // Prefer the backend cumulative counter when it is
            // ahead of the current UI state. This handles
            // reconnects and prevents stale zero values from
            // hiding a threat that was actually rendered.

            dashboardThreatCount =
                Math.max(
                    0,
                    backendThreatCount
                );

        }
        else if (
            isThreat
        ) {

            // If the event has a missing/stale/zero cumulative
            // counter, count the threat from the actual event.

            dashboardThreatCount += 1;

        }



        const threatCount =
            document.getElementById(
                "threat-count"
            );


        if (
            threatCount
        ) {

            threatCount.innerText =
                dashboardThreatCount;

        }


        // ----------------------------------------------------
        // ACTION
        // ----------------------------------------------------

        const action =
            getAction(
                event
            );


        // ----------------------------------------------------
        // FIREWALL RESULT
        // ----------------------------------------------------

        const firewall =
            event.firewall ||
            event.firewall_response ||
            event.defender ||
            {};


        const firewallStatus =
            String(
                firewall.status ||
                ""
            )
            .trim()
            .toUpperCase();


        const firewallSuccess =

            firewall.success === true ||

            firewallStatus ===
                "SUCCESS" ||

            firewallStatus ===
                "BLOCKED" ||

            firewallStatus ===
                "NEUTRALIZED";


        // ----------------------------------------------------
        // NEUTRALIZATION COUNTER
        // ----------------------------------------------------
        // The backend sends the authoritative cumulative
        // neutralized count with every security event.

        const backendNeutralizedCount =
            Number(
                event.neutralized
            );

        let isNeutralized = false;

        const eventNeutralized =
            event.neutralized === true ||
            event.neutralized === 1 ||
            event.neutralized === "1" ||
            String(
                event.neutralized ||
                ""
            ).toLowerCase() ===
                "true";

        // A BLOCK/ISOLATE/QUARANTINE action is treated as a
        // neutralization for the controlled E4 simulation.
        isNeutralized =
            isThreat &&
            (
                eventNeutralized ||
                firewallSuccess ||
                action === "BLOCK" ||
                action === "ISOLATE" ||
                action === "QUARANTINE"
            );

        if (
            Number.isFinite(
                backendNeutralizedCount
            ) &&
            backendNeutralizedCount > dashboardNeutralizedCount
        ) {

            // Prefer the backend cumulative value when it is
            // ahead of the current UI state.

            dashboardNeutralizedCount =
                Math.max(
                    0,
                    backendNeutralizedCount
                );

        }
        else if (
            isNeutralized
        ) {

            // If the backend sends zero/stale data, still count
            // the successfully blocked event visible in the UI.

            dashboardNeutralizedCount += 1;

        }



        const blockedCount =
            document.getElementById(
                "blocked-count"
            );


        if (
            blockedCount
        ) {

            blockedCount.innerText =
                dashboardNeutralizedCount;

        }


        // ----------------------------------------------------
        // THREAT TABLE
        // ----------------------------------------------------

        if (
            isThreat
        ) {

            renderThreatRow(
                event
            );

            updateAttackChart(
                event
            );

        }


        // ----------------------------------------------------
        // RISK CHART
        // ----------------------------------------------------

        updateRiskChart(
            event
        );


        // ----------------------------------------------------
        // CRITICAL COUNTER
        // ----------------------------------------------------

        const critical =
            document.getElementById(
                "critical"
            );


        const score =
            getRiskScore(
                event
            );


        if (
            critical &&
            score >= 80
        ) {

            const current =
                Number(
                    critical.innerText
                ) || 0;

            critical.innerText =
                current + 1;

        }


        console.log(
            "✅ SECURITY EVENT PROCESSED:",
            {

                attack:
                    attack,

                threat:
                    isThreat,

                score:
                    score,

                action:
                    action,

                neutralized:
                    isNeutralized

            }
        );

    }
);


// ============================================================
// THREAT DETAILS
// ============================================================

function showThreatDetails(event) {

    if (!event) {

        console.warn(
            "⚠️ No threat event supplied"
        );

        return;

    }


    console.log(
        "🔍 Opening Threat Investigation:",
        event
    );


    const packet =
        event.packet ||
        event.packet_info ||
        event;


    const flow =
        event.netflow ||
        event.features ||
        event.flow ||
        packet.netflow ||
        packet.flow ||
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
        event.firewall_response ||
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


    const prediction =
        getAttackName(
            event
        );


    const confidence =
        getConfidence(
            event
        );


    const riskScore =
        getRiskScore(
            event
        );


    const risk =
        getRiskLevel(
            event
        );


    const action =
        getAction(
            event
        );


    const model =
        getModelName(
            event
        );


    const reason =
        event.reason ||
        guardian.reason ||
        ai.reason ||
        "No investigation reason provided.";


    const time =
        event.time ||
        event.timestamp ||
        packet.timestamp ||
        packet.time ||
        "-";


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
        packet.src_port ??
        packet.source_port ??
        event.src_port ??
        event.source_port ??
        "-";


    const dstPort =
        packet.dst_port ??
        packet.destination_port ??
        event.dst_port ??
        event.destination_port ??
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


    const packetCount =
        flow.packet_count ??
        flow.packets ??
        "-";


    const pps =
        flow.packets_per_second ??
        flow.pps ??
        "-";


    const duration =
        flow.duration ??
        flow["Flow Duration"] ??
        "-";


    const bytesPerSecond =
        flow.bytes_per_second ??
        flow.bps ??
        flow["Flow Bytes/s"] ??
        "-";


    const totalBytes =
        flow.total_bytes ??
        flow.bytes ??
        flow["Total Length of Fwd Packets"] ??
        "-";


    const flowCount =
        flow.flow_count ??
        "-";


    const avgPacketSize =
        flow.avg_packet_size ??
        flow["Average Packet Size"] ??
        "-";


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


    const firewallStatus =
        firewall.status ||
        (
            action === "BLOCK"
                ? "PENDING / UNKNOWN"
                : "MONITORED"
        );


    const firewallRule =
        firewall.rule ||
        (
            action === "BLOCK"
                ? "BLOCK_SUSPICIOUS_TRAFFIC"
                : "MONITOR_TRAFFIC"
        );


    let severity =
        risk;


    const existing =
        document.getElementById(
            "threatDetailsModal"
        );


    if (existing) {

        existing.remove();

    }


    const modal =
        document.createElement(
            "div"
        );


    modal.id =
        "threatDetailsModal";


    modal.innerHTML = `

        <div class="investigation-overlay">

            <div class="investigation-panel">

                <div class="investigation-header">

                    <div>

                        <div class="investigation-kicker">
                            SECURITY OPERATIONS CENTER
                        </div>

                        <h2>
                            🔍 Threat Investigation
                        </h2>

                        <p>
                            Evidence-driven investigation
                            of detected network activity.
                        </p>

                    </div>

                    <div class="investigation-header-actions">

                        <span class="
                            investigation-severity
                            severity-${escapeHtml(
                                String(
                                    severity
                                ).toLowerCase()
                            )}
                        ">
                            ${escapeHtml(
                                severity
                            )}
                        </span>

                        <button
                            class="investigation-close"
                            type="button"
                            id="investigationCloseButton"
                        >
                            ✕
                        </button>

                    </div>

                </div>


                <div class="investigation-summary-grid">

                    ${investigationData(
                        "AI PREDICTION",
                        prediction
                    )}

                    ${investigationData(
                        "AI CONFIDENCE",
                        Math.round(
                            confidence
                        ) + "%"
                    )}

                    ${investigationData(
                        "RISK SCORE",
                        Math.round(
                            riskScore
                        ) + "/100"
                    )}

                    ${investigationData(
                        "DEFENDER ACTION",
                        action
                    )}

                    ${investigationData(
                        "MODEL",
                        model
                    )}

                    ${investigationData(
                        "DETECTION TIME",
                        time
                    )}

                </div>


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
                                ${escapeHtml(
                                    srcIp
                                )}
                            </strong>

                            <small>
                                Port
                                ${escapeHtml(
                                    String(
                                        srcPort
                                    )
                                )}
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
                                ${escapeHtml(
                                    dstIp
                                )}
                            </strong>

                            <small>
                                Port
                                ${escapeHtml(
                                    String(
                                        dstPort
                                    )
                                )}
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
                            packetSize === "-"
                                ? "-"
                                : String(
                                    packetSize
                                ) + " B"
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
                            "Threat Type",
                            prediction
                        )}

                        ${investigationData(
                            "Timestamp",
                            time
                        )}

                    </div>

                </div>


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
                                    prediction
                                )}

                            </div>


                            <div class="confidence-container">

                                <div class="confidence-label">

                                    <span>
                                        Model Confidence
                                    </span>

                                    <strong>
                                        ${Math.round(
                                            confidence
                                        )}%
                                    </strong>

                                </div>


                                <div class="confidence-track">

                                    <div
                                        class="confidence-fill"
                                        style="
                                            width:${Math.round(
                                                confidence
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
                                ${escapeHtml(
                                    reason
                                )}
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
                                confidence
                            ) + "%"
                        )}

                        ${investigationData(
                            "Risk Score",
                            Math.round(
                                riskScore
                            ) + "/100"
                        )}

                        ${investigationData(
                            "Model",
                            model
                        )}

                        ${investigationData(
                            "ML Result",
                            safeJson(
                                ml
                            )
                        )}

                    </div>

                </div>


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
                            pps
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


                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            📦 Packet Payload
                        </span>

                        <small>
                            PACKET CONTENT
                        </small>

                    </div>


                    <div class="investigation-data-grid">

                        ${investigationData(
                            "Payload Length",
                            payload.length ??
                            "-"
                        )}

                        ${investigationData(
                            "Payload Preview",
                            payload.preview ??
                            "No payload"
                        )}

                        ${investigationData(
                            "Hex Preview",
                            payload.hex_preview ??
                            "-"
                        )}

                    </div>

                </div>


                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            🚩 Transport Flags
                        </span>

                        <small>
                            TCP / TRANSPORT
                        </small>

                    </div>


                    <div class="flag-grid">

                        ${createFlag(
                            "SYN",
                            flags.SYN ??
                            flags.syn ??
                            0
                        )}

                        ${createFlag(
                            "ACK",
                            flags.ACK ??
                            flags.ack ??
                            0
                        )}

                        ${createFlag(
                            "RST",
                            flags.RST ??
                            flags.rst ??
                            0
                        )}

                        ${createFlag(
                            "FIN",
                            flags.FIN ??
                            flags.fin ??
                            0
                        )}

                        ${createFlag(
                            "PSH",
                            flags.PSH ??
                            flags.psh ??
                            0
                        )}

                        ${createFlag(
                            "URG",
                            flags.URG ??
                            flags.urg ??
                            0
                        )}

                    </div>

                </div>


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
                            "Threat score calculated from observed features."
                        )}

                        ${timelineItem(
                            "05",
                            "Guardian Decision",
                            "Guardian selected the defensive response."
                        )}

                        ${timelineItem(
                            "06",
                            "Defender Response",
                            `${String(
                                action
                            ).toUpperCase()} action recorded for this event.`
                        )}

                    </div>

                </div>


                ${renderAttackCorrelation(event)}


                <div class="investigation-section">

                    <div class="investigation-section-title">

                        <span>
                            🧾 Raw Security Event
                        </span>

                        <button
                            class="raw-event-toggle"
                            type="button"
                            id="rawEventToggleButton"
                        >
                            SHOW / HIDE
                        </button>

                    </div>


                    <pre
                        id="rawSecurityEvent"
                        class="raw-security-event"
                        style="display:none;"
                    >${escapeHtml(
                        JSON.stringify(
                            event,
                            null,
                            2
                        )
                    )}</pre>

                </div>


                <div class="
                    investigation-final
                    ${
                        [
                            "BLOCK",
                            "ISOLATE",
                            "QUARANTINE"
                        ].includes(
                            String(
                                action
                            ).toUpperCase()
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
                                    String(
                                        action
                                    ).toUpperCase()
                                )
                                    ? "🚫 DEFENSIVE ACTION"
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
                                    String(
                                        action
                                    ).toUpperCase()
                                )
                                    ? "Guardian and defensive controls responded to this event."
                                    : "The system is monitoring this activity for further evidence."
                            }

                        </span>

                    </div>


                    <button
                        class="investigation-close-bottom"
                        type="button"
                        id="investigationCloseBottom"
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


    const closeButton =
        document.getElementById(
            "investigationCloseButton"
        );


    if (closeButton) {

        closeButton.addEventListener(
            "click",
            closeThreatDetails
        );

    }


    const closeBottom =
        document.getElementById(
            "investigationCloseBottom"
        );


    if (closeBottom) {

        closeBottom.addEventListener(
            "click",
            closeThreatDetails
        );

    }


    const rawButton =
        document.getElementById(
            "rawEventToggleButton"
        );


    if (rawButton) {

        rawButton.addEventListener(
            "click",
            toggleRawSecurityEvent
        );

    }


    console.log(
        "✅ Threat investigation opened"
    );

}


// ============================================================
// TRAFFIC DETAILS
// ============================================================

function showTrafficDetails(packet) {

    if (!packet) {

        return;

    }


    const normalized =
        normalizeTrafficEvent(
            packet
        );


    if (!normalized) {

        return;

    }


    const event = {

        ...normalized,

        packet: {

            ...normalized,

            src_ip:
                normalized.src_ip,

            dst_ip:
                normalized.dst_ip,

            src_port:
                normalized.src_port,

            dst_port:
                normalized.dst_port,

            protocol:
                normalized.protocol,

            packet_size:
                normalized.packet_size,

            timestamp:
                normalized.timestamp,

            payload:
                normalized.payload ||
                {}

        },

        netflow:
            normalized.netflow ||
            normalized.flow ||
            {},

        prediction:
            normalized.prediction ||
            "BENIGN",

        attack:
            normalized.attack ||
            "BENIGN",

        confidence:
            normalized.confidence ??
            0,

        risk_score:
            normalized.risk_score ??
            0,

        action:
            normalized.action ||
            "MONITOR"

    };


    showThreatDetails(
        event
    );

}


// ============================================================
// INVESTIGATION DATA
// ============================================================

function investigationData(
    label,
    value
) {

    return `

        <div class="investigation-data-card">

            <span>
                ${escapeHtml(
                    label
                )}
            </span>

            <strong>
                ${escapeHtml(
                    valueOrDash(
                        value
                    )
                )}
            </strong>

        </div>

    `;

}


// ============================================================
// TIMELINE
// ============================================================

function timelineItem(
    number,
    title,
    description
) {

    return `

        <div class="timeline-item">

            <div class="timeline-number">

                ${escapeHtml(
                    number
                )}

            </div>

            <div class="timeline-content">

                <strong>
                    ${escapeHtml(
                        title
                    )}
                </strong>

                <p>
                    ${escapeHtml(
                        description
                    )}
                </p>

            </div>

        </div>

    `;

}


// ============================================================
// FLAG
// ============================================================

function createFlag(
    name,
    value
) {

    const numeric =
        Number(
            value
        ) || 0;


    const active =
        numeric > 0;


    return `

        <div class="flag-item">

            <strong>
                ${escapeHtml(
                    name
                )}
            </strong>

            <span>
                ${active
                    ? escapeHtml(
                        String(
                            value
                        )
                    )
                    : "0"
                }
            </span>

        </div>

    `;

}


// ============================================================
// SAFE JSON
// ============================================================

function safeJson(value) {

    try {

        return JSON.stringify(
            value
        );

    }

    catch (error) {

        return "-";

    }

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
// RESET DASHBOARD
// ============================================================

function resetDashboardCounters() {

    dashboardPacketCount =
        0;

    dashboardThreatCount =
        0;

    dashboardNeutralizedCount =
        0;

    processedPacketIds.clear();

    processedSecurityEventIds.clear();


    const packetElement =
        document.getElementById(
            "packet-count"
        );


    const threatElement =
        document.getElementById(
            "threat-count"
        );


    const blockedElement =
        document.getElementById(
            "blocked-count"
        );


    if (packetElement) {

        packetElement.innerText =
            "0";

    }


    if (threatElement) {

        threatElement.innerText =
            "0";

    }


    if (blockedElement) {

        blockedElement.innerText =
            "0";

    }


    console.log(
        "🔄 Dashboard counters reset"
    );

}


// ============================================================
// SIMULATION EVENT
// ============================================================

socket.on(
    "simulation_event",
    function (event) {

        console.log(
            "🧪 SIMULATION EVENT:",
            event
        );


        if (!event) {

            return;

        }


        updateAIThreatEngine(
            event
        );

    }
);

// ============================================================
// ATTACK CORRELATION RENDERER
// ============================================================

function renderAttackCorrelation(event) {

    if (!event || typeof event !== "object") {

        return "";
    }


    const correlation =
        event.correlation;


    if (
        !correlation ||
        typeof correlation !== "object"
    ) {

        return "";
    }


    const correlationId =
        correlation.correlation_id ||
        "-";


    const sourceIp =
        correlation.source_ip ||
        event.source_ip ||
        event.source ||
        event.ip ||
        "-";


    const eventCount =
        Number(
            correlation.event_count || 0
        );


    const multiStage =
        Boolean(
            correlation.multi_stage
        );


    const attacks =
        Array.isArray(
            correlation.related_attack_types
        )
            ? correlation.related_attack_types
            : [];


    const stages =
        Array.isArray(
            correlation.attack_stages
        )
            ? correlation.attack_stages
            : [];


    const attackChain =
        Array.isArray(
            correlation.attack_chain
        )
            ? correlation.attack_chain
            : [];


    if (
        eventCount < 2 &&
        attacks.length < 2 &&
        !multiStage
    ) {

        return "";
    }


    let chainHtml = "";


    if (attackChain.length > 0) {

        chainHtml =
            attackChain
                .map(function (item, index) {

                    const attack =
                        escapeHtml(
                            item.attack || "-"
                        );


                    const stage =
                        escapeHtml(
                            item.stage || "OTHER"
                        );


                    const time =
                        escapeHtml(
                            item.time || ""
                        );


                    return `
                        <div class="correlation-chain-item">

                            <div class="correlation-chain-marker">
                                ${index + 1}
                            </div>

                            <div class="correlation-chain-content">

                                <strong>
                                    ${attack}
                                </strong>

                                <span class="correlation-stage">
                                    ${stage}
                                </span>

                                ${
                                    time
                                        ? `
                                            <small>
                                                ${time}
                                            </small>
                                          `
                                        : ""
                                }

                            </div>

                        </div>
                    `;

                })
                .join("");

    } else {

        chainHtml =
            attacks
                .map(function (attack, index) {

                    const safeAttack =
                        escapeHtml(
                            attack
                        );


                    const stage =
                        escapeHtml(
                            stages[index] ||
                            "OTHER"
                        );


                    return `
                        <div class="correlation-chain-item">

                            <div class="correlation-chain-marker">
                                ${index + 1}
                            </div>

                            <div class="correlation-chain-content">

                                <strong>
                                    ${safeAttack}
                                </strong>

                                <span class="correlation-stage">
                                    ${escapeHtml(stage)}
                                </span>

                            </div>

                        </div>
                    `;

                })
                .join("");
    }


    return `

        <div class="investigation-section correlation-panel">

            <div class="investigation-section-title">

                <span>
                    🔗 Attack Correlation
                </span>

                <span class="
                    correlation-status
                    ${
                        multiStage
                            ? "correlation-multistage"
                            : "correlation-active"
                    }
                ">
                    ${
                        multiStage
                            ? "MULTI-STAGE"
                            : "CORRELATED"
                    }
                </span>

            </div>


            <div class="correlation-summary">

                <div class="correlation-stat">

                    <span>
                        CORRELATION ID
                    </span>

                    <strong>
                        ${escapeHtml(
                            correlationId
                        )}
                    </strong>

                </div>


                <div class="correlation-stat">

                    <span>
                        SOURCE IP
                    </span>

                    <strong>
                        ${escapeHtml(
                            sourceIp
                        )}
                    </strong>

                </div>


                <div class="correlation-stat">

                    <span>
                        RELATED EVENTS
                    </span>

                    <strong>
                        ${eventCount}
                    </strong>

                </div>


                <div class="correlation-stat">

                    <span>
                        ATTACK TYPES
                    </span>

                    <strong>
                        ${attacks.length}
                    </strong>

                </div>

            </div>


            <div class="correlation-chain">

                <div class="correlation-chain-title">
                    ATTACK CHAIN
                </div>

                ${
                    chainHtml ||
                    `
                        <div class="correlation-empty">
                            No correlated attack chain available.
                        </div>
                    `
                }

            </div>


            ${
                multiStage
                    ? `
                        <div class="correlation-warning">
                            <strong>
                                ⚠ MULTI-STAGE ACTIVITY
                            </strong>

                            <span>
                                Multiple attack stages were
                                observed from the same source
                                within the correlation window.
                            </span>
                        </div>
                    `
                    : ""
            }

        </div>

    `;
}


// ============================================================
// END ATTACK CORRELATION RENDERER
// ============================================================



// ============================================================
// CLEAR STALE THREAT ROWS
// ============================================================

function clearStaleThreatRows() {

    const threatTable =
        document.getElementById(
            "threat-table"
        );

    if (!threatTable) {

        return;

    }


    const tbody =
        threatTable.querySelector(
            "tbody"
        );

    if (!tbody) {

        return;

    }


    console.log(
        "🧹 Clearing stale threat rows"
    );


    tbody.innerHTML = "";


    dashboardThreatCount = 0;


    const threatCount =
        document.getElementById(
            "threat-count"
        );


    if (threatCount) {

        threatCount.innerText = "0";

    }

}


// ============================================================
// DOM READY
// ============================================================

document.addEventListener(
    "DOMContentLoaded",
    function () {

        console.log(
            "🛡️ Dashboard initialized"
        );


        initializeDashboardCountersFromDOM();


// --------------------------------------------------------
// Remove old threat rows from previous dashboard state
// --------------------------------------------------------

        clearStaleThreatRows();


// --------------------------------------------------------
// Remove old threat rows from previous dashboard state
// --------------------------------------------------------



        const packetElement =
            document.getElementById(
                "packet-count"
            );


        const threatElement =
            document.getElementById(
                "threat-count"
            );


        const blockedElement =
            document.getElementById(
                "blocked-count"
            );


        if (
            packetElement &&
            packetElement.innerText.trim() === ""
        ) {

            packetElement.innerText =
                "0";

        }


        if (
            threatElement &&
            threatElement.innerText.trim() === ""
        ) {

            threatElement.innerText =
                "0";

        }


        if (
            blockedElement &&
            blockedElement.innerText.trim() === ""
        ) {

            blockedElement.innerText =
                "0";

        }


        console.log(
            "✅ Dashboard initialization complete"
        );

    }
);


// ============================================================
// PREVENT ACCIDENTAL FORM SUBMISSION
// ============================================================

document.addEventListener(
    "submit",
    function (event) {

        const form =
            event.target;


        if (
            form &&
            form.dataset &&
            form.dataset.dashboardForm ===
                "true"
        ) {

            event.preventDefault();

        }

    }
);


// ============================================================
// FINAL STATUS
// ============================================================

console.log(
    "✅ CYBER AI SOC Dashboard JS loaded successfully"
);

console.log(
    "📊 Dashboard state:",
    {

        packets:
            dashboardPacketCount,

        threats:
            dashboardThreatCount,

        neutralized:
            dashboardNeutralizedCount

    }
);