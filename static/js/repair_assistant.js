/* =========================================================
   SMART REPAIR ASSISTANT
   Customer-specific, device-aware diagnosis engine
   ========================================================= */

(function () {
    "use strict";

    document.addEventListener("DOMContentLoaded", function () {

        const form = document.querySelector(
            'form[action*="customer_repair_assistant"]'
        );

        if (!form) {
            return;
        }

        const deviceType = document.getElementById("device_type");
        const brand = document.getElementById("brand");
        const model = document.getElementById("model");
        const problem = document.getElementById("problem");

        const diagnoseButton = form.querySelector(
            'button[type="submit"]'
        );

        if (!deviceType || !problem || !diagnoseButton) {
            return;
        }

        /* =====================================================
           MAIN DIAGNOSIS DATABASE
           ===================================================== */

        const diagnosisDatabase = {

            mobile: [
                {
                    keywords: [
                        "not charging",
                        "charging nahi",
                        "charge nahi",
                        "charger",
                        "charging"
                    ],
                    summary:
                        "The mobile may have a charging-port, charging-cable, adapter, battery, or power-management issue.",

                    causes: [
                        "Damaged or loose charging cable.",
                        "Faulty charging adapter or power source.",
                        "Dust, dirt, or damage inside the charging port.",
                        "Battery health or battery connector issue.",
                        "Charging circuit or motherboard fault."
                    ],

                    checks: [
                        "Try a different compatible charging cable.",
                        "Try another compatible charging adapter.",
                        "Check the charging port for visible dust or damage.",
                        "Restart the mobile and try charging again.",
                        "If the problem continues, technician inspection is recommended."
                    ],

                    recommendation:
                        "If multiple chargers do not work, professional inspection of the charging port, battery, and charging circuit is recommended."
                },

                {
                    keywords: [
                        "screen",
                        "display",
                        "black screen",
                        "screen black",
                        "display not showing",
                        "touch not working",
                        "touch"
                    ],
                    summary:
                        "The issue may be related to the display, display connector, touch layer, software, or internal hardware.",

                    causes: [
                        "Display connector may be loose or damaged.",
                        "Display panel may have a hardware fault.",
                        "Touch digitizer may be damaged.",
                        "Temporary software or system problem.",
                        "Internal board or display circuit issue."
                    ],

                    checks: [
                        "Restart the mobile.",
                        "Check whether the device produces sound or vibration.",
                        "Check for visible cracks or physical damage.",
                        "Try increasing screen brightness if the display is partially visible.",
                        "If the screen remains unusable, technician inspection is recommended."
                    ],

                    recommendation:
                        "If the phone powers on but the display or touch remains unusable, professional display and connector inspection is recommended."
                },

                {
                    keywords: [
                        "battery",
                        "battery drain",
                        "battery drains",
                        "heating",
                        "overheating",
                        "hot"
                    ],
                    summary:
                        "The problem may be caused by battery health, background applications, charging hardware, or an internal power-management issue.",

                    causes: [
                        "Battery may have degraded health.",
                        "High background application usage.",
                        "Charging adapter or cable may be unsuitable.",
                        "Device may be overheating because of heavy workload.",
                        "Battery or power-management circuit may have a hardware fault."
                    ],

                    checks: [
                        "Check battery usage in device settings.",
                        "Close unnecessary background applications.",
                        "Use the original or compatible charger.",
                        "Restart the device.",
                        "Avoid using the device heavily while charging."
                    ],

                    recommendation:
                        "If battery drain or overheating continues after basic checks, battery health and power-management hardware should be inspected."
                },

                {
                    keywords: [
                        "slow",
                        "lag",
                        "hang",
                        "freezing",
                        "stuck"
                    ],
                    summary:
                        "The mobile may be experiencing storage pressure, excessive background processes, software problems, or hardware limitations.",

                    causes: [
                        "Low available storage.",
                        "Too many background applications.",
                        "Outdated or problematic software.",
                        "Large application cache or temporary files.",
                        "Possible hardware performance issue."
                    ],

                    checks: [
                        "Check available storage.",
                        "Close unused applications.",
                        "Restart the device.",
                        "Remove unnecessary files and applications.",
                        "Install available system updates."
                    ],

                    recommendation:
                        "If performance remains poor after freeing storage and restarting, professional software or hardware diagnosis is recommended."
                }
            ],

            laptop: [
                {
                    keywords: [
                        "display",
                        "screen",
                        "black screen",
                        "display not showing"
                    ],
                    summary:
                        "The laptop may have a display panel, display cable, RAM, graphics, or motherboard-related issue.",

                    causes: [
                        "Loose or damaged display cable.",
                        "Faulty laptop display panel.",
                        "RAM connection problem.",
                        "Graphics-related hardware issue.",
                        "Motherboard or display circuit fault."
                    ],

                    checks: [
                        "Restart the laptop.",
                        "Check whether power and keyboard indicators are working.",
                        "Connect an external display if available.",
                        "Check whether the display changes when the lid is moved.",
                        "If there is still no display, technician inspection is recommended."
                    ],

                    recommendation:
                        "If the laptop powers on but produces no display, professional inspection of RAM, display cable, panel, and graphics hardware is recommended."
                },

                {
                    keywords: [
                        "not turning on",
                        "does not turn on",
                        "power",
                        "dead",
                        "no power"
                    ],
                    summary:
                        "The laptop may have a charger, battery, DC jack, power circuit, or motherboard-related problem.",

                    causes: [
                        "Faulty power adapter.",
                        "Battery problem.",
                        "Damaged charging/DC jack.",
                        "Power circuit failure.",
                        "Motherboard fault."
                    ],

                    checks: [
                        "Disconnect the charger and reconnect it firmly.",
                        "Try another compatible power outlet.",
                        "Check the charger for visible damage.",
                        "If possible, test with a known compatible charger.",
                        "Do not continue using a damaged or overheating charger."
                    ],

                    recommendation:
                        "If the laptop remains completely unresponsive, professional power-system and motherboard inspection is recommended."
                },

                {
                    keywords: [
                        "slow",
                        "lag",
                        "hang",
                        "freezing",
                        "performance"
                    ],
                    summary:
                        "The laptop may be affected by insufficient RAM, low storage, background programs, overheating, or software issues.",

                    causes: [
                        "Low RAM or high memory usage.",
                        "Low available storage.",
                        "Too many startup or background applications.",
                        "Overheating or dust buildup.",
                        "Operating-system or software problem."
                    ],

                    checks: [
                        "Check Task Manager for CPU and memory usage.",
                        "Check available storage.",
                        "Close unnecessary applications.",
                        "Restart the laptop.",
                        "Check whether the cooling vents are blocked."
                    ],

                    recommendation:
                        "If the laptop remains slow after basic software checks, RAM, storage, cooling, and system health should be professionally checked."
                },

                {
                    keywords: [
                        "heating",
                        "overheating",
                        "fan",
                        "hot"
                    ],
                    summary:
                        "The laptop may be overheating because of blocked ventilation, dust, heavy workload, fan problems, or thermal-paste degradation.",

                    causes: [
                        "Dust accumulation inside the cooling system.",
                        "Blocked ventilation.",
                        "Cooling fan problem.",
                        "Heavy CPU/GPU workload.",
                        "Thermal-management problem."
                    ],

                    checks: [
                        "Keep ventilation openings clear.",
                        "Avoid using the laptop on soft surfaces.",
                        "Check whether the cooling fan is operating.",
                        "Close unnecessary high-resource applications.",
                        "Allow the laptop to cool before continued heavy use."
                    ],

                    recommendation:
                        "Persistent overheating should be inspected by a technician because cooling-system problems can damage internal components."
                }
            ],

            computer: [
                {
                    keywords: [
                        "not turning on",
                        "no power",
                        "power",
                        "dead"
                    ],
                    summary:
                        "The computer may have a power-supply, motherboard, cable, or internal component issue.",

                    causes: [
                        "Power cable or outlet problem.",
                        "Faulty power supply unit.",
                        "Loose internal connection.",
                        "Motherboard problem.",
                        "RAM or other component fault."
                    ],

                    checks: [
                        "Check the power cable.",
                        "Try another power outlet.",
                        "Check whether motherboard or cabinet indicators turn on.",
                        "Disconnect unnecessary USB devices.",
                        "If there is still no power, technician inspection is recommended."
                    ],

                    recommendation:
                        "If the computer remains completely unresponsive, professional power-supply and motherboard diagnosis is recommended."
                },

                {
                    keywords: [
                        "display",
                        "monitor",
                        "no display",
                        "screen"
                    ],
                    summary:
                        "The computer may have a monitor, HDMI/DisplayPort cable, graphics card, RAM, or motherboard-related problem.",

                    causes: [
                        "Faulty display cable.",
                        "Monitor input problem.",
                        "Graphics card issue.",
                        "RAM connection problem.",
                        "Motherboard or display-output fault."
                    ],

                    checks: [
                        "Check the monitor power.",
                        "Select the correct monitor input.",
                        "Reconnect the display cable.",
                        "Try another compatible display cable.",
                        "If there is still no display, technician inspection is recommended."
                    ],

                    recommendation:
                        "Persistent no-display issues should be checked professionally, especially if the computer powers on normally."
                },

                {
                    keywords: [
                        "slow",
                        "lag",
                        "hang",
                        "freezing"
                    ],
                    summary:
                        "The computer may be experiencing high resource usage, storage problems, overheating, or software issues.",

                    causes: [
                        "High CPU or RAM usage.",
                        "Insufficient free storage.",
                        "Too many background applications.",
                        "Overheating.",
                        "Operating-system or software problem."
                    ],

                    checks: [
                        "Check CPU and RAM usage.",
                        "Check available storage.",
                        "Close unnecessary applications.",
                        "Restart the computer.",
                        "Check cooling and ventilation."
                    ],

                    recommendation:
                        "If performance does not improve, professional system, storage, RAM, and cooling inspection is recommended."
                }
            ],

            tv: [
                {
                    keywords: [
                        "not turning on",
                        "no power",
                        "power",
                        "dead"
                    ],
                    summary:
                        "The TV may have a power-supply, remote, cable, or internal power-board issue.",

                    causes: [
                        "Power outlet problem.",
                        "Damaged power cable.",
                        "Remote-control battery or remote issue.",
                        "TV power-supply board fault.",
                        "Internal motherboard problem."
                    ],

                    checks: [
                        "Check the wall power outlet.",
                        "Reconnect the TV power cable.",
                        "Try turning the TV on using its physical power button.",
                        "Replace remote batteries if required.",
                        "If the TV remains off, technician inspection is recommended."
                    ],

                    recommendation:
                        "If the TV does not power on from its physical button, professional power-board inspection is recommended."
                },

                {
                    keywords: [
                        "no picture",
                        "black screen",
                        "display",
                        "screen"
                    ],
                    summary:
                        "The TV may have a backlight, panel, cable, input-source, or main-board issue.",

                    causes: [
                        "Incorrect input source.",
                        "HDMI or source-device problem.",
                        "Backlight failure.",
                        "Display panel fault.",
                        "Main-board or display circuit issue."
                    ],

                    checks: [
                        "Check the selected input source.",
                        "Reconnect HDMI or other input cables.",
                        "Try another input source.",
                        "Check whether sound is still working.",
                        "If the picture remains absent, technician inspection is recommended."
                    ],

                    recommendation:
                        "If sound works but there is no picture, professional inspection of the backlight, panel, and display circuits is recommended."
                },

                {
                    keywords: [
                        "sound",
                        "audio",
                        "no sound",
                        "speaker"
                    ],
                    summary:
                        "The TV audio problem may be caused by settings, external devices, speakers, or the audio circuit.",

                    causes: [
                        "TV may be muted.",
                        "Incorrect audio output setting.",
                        "External device audio issue.",
                        "Internal speaker fault.",
                        "Audio circuit or main-board problem."
                    ],

                    checks: [
                        "Check the TV volume and mute setting.",
                        "Check audio-output settings.",
                        "Disconnect external audio devices and test again.",
                        "Try another source.",
                        "If there is still no sound, technician inspection is recommended."
                    ],

                    recommendation:
                        "Persistent audio failure should be checked by a technician for speaker and audio-circuit faults."
                }
            ],

            "audio device": [
                {
                    keywords: [
                        "no sound",
                        "sound",
                        "audio",
                        "speaker",
                        "not working"
                    ],
                    summary:
                        "The audio device may have a power, connection, speaker, battery, or internal audio-circuit problem.",

                    causes: [
                        "Loose or incorrect connection.",
                        "Low or failed battery.",
                        "Speaker component fault.",
                        "Bluetooth or source-device problem.",
                        "Internal audio-circuit fault."
                    ],

                    checks: [
                        "Check device power.",
                        "Check the volume level.",
                        "Reconnect the audio source.",
                        "Try another compatible source device.",
                        "If the issue continues, technician inspection is recommended."
                    ],

                    recommendation:
                        "If the device remains silent after connection and power checks, professional speaker and audio-circuit inspection is recommended."
                }
            ],

            printer: [
                {
                    keywords: [
                        "not printing",
                        "print",
                        "printing",
                        "paper",
                        "paper jam"
                    ],
                    summary:
                        "The printer may have a paper-feed, connection, cartridge, driver, or internal mechanical issue.",

                    causes: [
                        "Paper jam or incorrect paper placement.",
                        "Low or empty ink/toner.",
                        "USB or network connection problem.",
                        "Printer driver issue.",
                        "Paper-feed or mechanical fault."
                    ],

                    checks: [
                        "Check for visible paper jams.",
                        "Check ink or toner level.",
                        "Reconnect the printer.",
                        "Restart the printer and computer.",
                        "Check whether the correct printer is selected."
                    ],

                    recommendation:
                        "If the printer still cannot print after basic checks, professional inspection of the paper-feed and printing mechanism is recommended."
                }
            ],

            "gaming console": [
                {
                    keywords: [
                        "not turning on",
                        "no power",
                        "dead",
                        "power"
                    ],
                    summary:
                        "The gaming console may have a power adapter, cable, overheating, or internal power-circuit issue.",

                    causes: [
                        "Power cable problem.",
                        "Power adapter issue.",
                        "Overheating protection.",
                        "Internal power-supply fault.",
                        "Motherboard or power-circuit issue."
                    ],

                    checks: [
                        "Check the power cable.",
                        "Try another compatible outlet.",
                        "Disconnect the console for a few minutes and restart it.",
                        "Check ventilation around the console.",
                        "If it remains unresponsive, technician inspection is recommended."
                    ],

                    recommendation:
                        "Persistent power failure should be professionally diagnosed before opening the console."
                },

                {
                    keywords: [
                        "overheating",
                        "heating",
                        "hot",
                        "fan"
                    ],
                    summary:
                        "The console may be overheating because of blocked ventilation, dust, fan problems, or heavy workload.",

                    causes: [
                        "Blocked ventilation.",
                        "Dust accumulation.",
                        "Cooling-fan problem.",
                        "Long high-load operation.",
                        "Internal thermal-management issue."
                    ],

                    checks: [
                        "Place the console in an open ventilated area.",
                        "Do not block ventilation openings.",
                        "Allow the console to cool.",
                        "Avoid extended use if it becomes unusually hot.",
                        "If overheating continues, technician inspection is recommended."
                    ],

                    recommendation:
                        "Persistent overheating should be inspected professionally to prevent damage to internal components."
                }
            ],

            "other electronics": [
                {
                    keywords: [
                        "not working",
                        "power",
                        "dead",
                        "not turning on"
                    ],
                    summary:
                        "The device may have a power, connection, component, or internal hardware problem.",

                    causes: [
                        "Power supply or adapter problem.",
                        "Loose or damaged connection.",
                        "Internal component failure.",
                        "Circuit-board issue.",
                        "Device-specific hardware fault."
                    ],

                    checks: [
                        "Check the power source.",
                        "Check cables and connections.",
                        "Restart the device if possible.",
                        "Try a known compatible accessory.",
                        "If the issue continues, technician inspection is recommended."
                    ],

                    recommendation:
                        "Because the device type is not specific, professional inspection is recommended for an accurate diagnosis."
                }
            ]
        };


        /* =====================================================
           FALLBACK DIAGNOSIS
           ===================================================== */

        const fallbackDiagnosis = {
            summary:
                "Based on the problem you described, the exact fault cannot be confirmed without physical inspection.",

            causes: [
                "Connection or component issue.",
                "Power or hardware issue.",
                "Device-specific internal fault."
            ],

            checks: [
                "Restart the device.",
                "Check cables and power connections.",
                "Try the device with a known working accessory.",
                "Check for visible physical damage.",
                "If the problem continues, technician inspection is recommended."
            ],

            recommendation:
                "A technician should inspect the device to confirm the exact fault and provide the correct repair."
        };


        /* =====================================================
           TEXT NORMALIZATION
           ===================================================== */

        function normalizeText(value) {

            return String(value || "")
                .toLowerCase()
                .trim()
                .replace(/[^\p{L}\p{N}\s]/gu, " ")
                .replace(/\s+/g, " ");
        }


        /* =====================================================
           FIND BEST MATCH
           ===================================================== */

        function findDiagnosis(device, userProblem) {

            const normalizedProblem = normalizeText(userProblem);

            const deviceKey = normalizeText(device);

            const deviceRules =
                diagnosisDatabase[deviceKey] || [];

            let bestRule = null;
            let bestScore = 0;

            deviceRules.forEach(function (rule) {

                let score = 0;

                rule.keywords.forEach(function (keyword) {

                    const normalizedKeyword =
                        normalizeText(keyword);

                    if (
                        normalizedKeyword &&
                        normalizedProblem.includes(
                            normalizedKeyword
                        )
                    ) {
                        score += normalizedKeyword.length >= 8
                            ? 3
                            : 1;
                    }
                });

                if (score > bestScore) {
                    bestScore = score;
                    bestRule = rule;
                }
            });

            if (!bestRule) {
                return fallbackDiagnosis;
            }

            return {
                summary: bestRule.summary,
                causes: bestRule.causes,
                checks: bestRule.checks,
                recommendation: bestRule.recommendation
            };
        }


        /* =====================================================
           CREATE RESULT CARD
           ===================================================== */

        function createResultCard(diagnosis, customerData) {

            const oldResult =
                document.querySelector(
                    ".repair-assistant-dynamic-result"
                );

            if (oldResult) {
                oldResult.remove();
            }

            const resultCard =
                document.createElement("section");

            resultCard.className =
                "result-card repair-assistant-dynamic-result";

            const causesHtml =
                diagnosis.causes
                    .map(function (cause) {
                        return "<li>" +
                            escapeHtml(cause) +
                            "</li>";
                    })
                    .join("");

            const checksHtml =
                diagnosis.checks
                    .map(function (check) {
                        return "<li>" +
                            escapeHtml(check) +
                            "</li>";
                    })
                    .join("");

            resultCard.innerHTML = `
                <div class="result-heading">
                    <div class="result-icon">✓</div>

                    <h2>
                        Repair Assistant Result
                    </h2>
                </div>

                <div class="result-section">
                    <h3>
                        Possible Diagnosis
                    </h3>

                    <p>
                        ${escapeHtml(diagnosis.summary)}
                    </p>
                </div>

                <div class="result-section">
                    <h3>
                        Possible Causes
                    </h3>

                    <ul class="result-list">
                        ${causesHtml}
                    </ul>
                </div>

                <div class="result-section">
                    <h3>
                        Things You Can Check
                    </h3>

                    <ul class="result-list">
                        ${checksHtml}
                    </ul>
                </div>

                <div class="recommendation">
                    <strong>
                        Recommended Action:
                    </strong>

                    ${escapeHtml(
                        diagnosis.recommendation
                    )}
                </div>

                <div class="assistant-context">
                    <strong>
                        Analysis:
                    </strong>

                    ${escapeHtml(
                        customerData.deviceType
                    )}

                    ${customerData.brand
                        ? " • " +
                          escapeHtml(customerData.brand)
                        : ""}

                    ${customerData.model
                        ? " • " +
                          escapeHtml(customerData.model)
                        : ""}
                </div>
            `;

            const assistantCard =
                document.querySelector(".assistant-card");

            if (assistantCard) {
                assistantCard.insertAdjacentElement(
                    "afterend",
                    resultCard
                );
            }

            resultCard.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });
        }


        /* =====================================================
           HTML ESCAPE
           ===================================================== */

        function escapeHtml(value) {

            return String(value || "")
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;")
                .replace(/'/g, "&#039;");
        }


        /* =====================================================
           ADDITIONAL STYLE
           ===================================================== */

        const style =
            document.createElement("style");

        style.textContent = `
            .assistant-context {
                margin-top: 18px;
                padding: 13px 15px;
                border-radius: 12px;
                background: #f8fafc;
                border: 1px solid #e2e8f0;
                color: #475569;
                font-size: 14px;
                line-height: 1.6;
            }

            .assistant-context strong {
                color: #172033;
                margin-right: 5px;
            }

            .repair-assistant-dynamic-result {
                animation: repairAssistantResultIn 0.25s ease;
            }

            @keyframes repairAssistantResultIn {
                from {
                    opacity: 0;
                    transform: translateY(10px);
                }

                to {
                    opacity: 1;
                    transform: translateY(0);
                }
            }

            .diagnose-button.is-loading {
                opacity: 0.75;
                cursor: wait;
            }
        `;

        document.head.appendChild(style);


        /* =====================================================
           FORM SUBMIT
           ===================================================== */

        form.addEventListener(
            "submit",
            function (event) {

                event.preventDefault();

                const selectedDevice =
                    deviceType.value.trim();

                const enteredProblem =
                    problem.value.trim();

                const enteredBrand =
                    brand
                        ? brand.value.trim()
                        : "";

                const enteredModel =
                    model
                        ? model.value.trim()
                        : "";

                if (!selectedDevice) {

                    alert(
                        "Please select your device type."
                    );

                    deviceType.focus();

                    return;
                }

                if (!enteredProblem) {

                    alert(
                        "Please describe your device problem."
                    );

                    problem.focus();

                    return;
                }

                diagnoseButton.classList.add(
                    "is-loading"
                );

                diagnoseButton.disabled = true;

                diagnoseButton.textContent =
                    "🔍 Analysing Problem...";

                setTimeout(function () {

                    const diagnosis =
                        findDiagnosis(
                            selectedDevice,
                            enteredProblem
                        );

                    createResultCard(
                        diagnosis,
                        {
                            deviceType:
                                selectedDevice,

                            brand:
                                enteredBrand,

                            model:
                                enteredModel,

                            problem:
                                enteredProblem
                        }
                    );

                    diagnoseButton.classList.remove(
                        "is-loading"
                    );

                    diagnoseButton.disabled = false;

                    diagnoseButton.textContent =
                        "🔍 Diagnose Problem";

                }, 450);
            }
        );

    });

})();