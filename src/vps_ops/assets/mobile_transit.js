// Run in Clash as a Loon module; the profile override supplies the probe groups.
(function () {
    const transit = __TRANSIT_NAME__;
    const probeUrl = __PROBE_URL__;
    const automatic = transit + "-Auto";
    const measured = transit + "-Measured";
    const probe = transit + "-Probe";
    const bytes = 1048576;
    const limit = 4;
    const lockKey = "vps-ops." + transit + ".lock";
    const roundKey = "vps-ops." + transit + ".round";
    const resultKey = "vps-ops." + transit + ".result";
    let finished = false;
    const phase =
        typeof $script === "undefined" ? "http-request" : $script.type;

    if (typeof $script !== "undefined" && $script.type === "generic") {
        let result;
        try {
            result = JSON.parse($persistentStore.read(resultKey) || "null");
        } catch (_) {
            result = null;
        }
        const messages = {
            manual: "中转已手动选择，自动测速暂停。",
            missing: "缺少测速策略组，请更新机场覆写。",
            unavailable: "没有候选线路完成下载。",
            changed: "测速期间中转选择发生变化，已保留当前选择。",
            failed: "测速结果无法应用到当前策略组。",
            trigger: "测速请求未进入手机代理，请检查模块和连接。",
        };
        let content = result ? messages[result.status] : "等待首次测速。";
        if (result && result.status === "ok") {
            content = "当前中转：" + result.selected + "\n";
            content += result.samples
                .map(
                    (item) =>
                        item.name +
                        "  " +
                        ((bytes * 8) / item.milliseconds / 1000).toFixed(1) +
                        " Mbps",
                )
                .join("\n");
        }
        $done({ title: "Alice 中转测速", content });
        return;
    }

    if (phase === "cron") {
        $httpClient.get(
            { url: "http://alice-transit.invalid/measure", timeout: 65000 },
            function (error, response) {
                if (error || !response || response.status !== 204) {
                    $persistentStore.write(
                        JSON.stringify({ time: Date.now(), status: "trigger" }),
                        resultKey,
                    );
                }
                $done();
            },
        );
        return;
    }
    if (phase !== "http-request") {
        $done();
        return;
    }

    function reply() {
        $done({ response: { status: 204, headers: {}, body: "" } });
    }

    function finish(reason) {
        if (finished) return;
        finished = true;
        if (reason)
            $persistentStore.write(
                JSON.stringify({ time: Date.now(), status: reason }),
                resultKey,
            );
        $persistentStore.write("0", lockKey);
        reply();
    }

    const now = Date.now();
    const lockedAt = Number($persistentStore.read(lockKey) || 0);
    if (lockedAt > 0 && now - lockedAt < 120000) {
        reply();
        return;
    }
    $persistentStore.write(String(now), lockKey);

    if ($config.getSelectedPolicy(transit) !== automatic) {
        console.log(
            "Alice transit is manually selected or the probe override is unavailable.",
        );
        finish($config.getSelectedPolicy(transit) ? "manual" : "missing");
        return;
    }
    const measuredSelection = $config.getSelectedPolicy(measured);
    const selection = measuredSelection ? measured : automatic;
    const initial = measuredSelection || $config.getSelectedPolicy(automatic);
    if (!initial || !$config.getSelectedPolicy(probe)) {
        console.log("Alice transit probe groups are unavailable.");
        finish("missing");
        return;
    }

    $config.getSubPolicies(selection, function (text) {
        let members;
        try {
            members = JSON.parse(text)
                .filter((item) => item.type !== "group")
                .map((item) => item.name)
                .filter((name) => typeof name === "string");
        } catch (error) {
            console.log("Cannot read Alice transit candidates: " + error);
            finish("missing");
            return;
        }
        const available = [...new Set(members)];
        const selected = [];
        for (const name of ["DIRECT", initial]) {
            if (available.includes(name) && !selected.includes(name))
                selected.push(name);
        }
        const others = available.filter((name) => !selected.includes(name));
        const round = Number($persistentStore.read(roundKey) || 0);
        const slots = Math.min(limit - selected.length, others.length);
        const step = Math.max(
            1,
            Math.floor(others.length / Math.max(1, slots)),
        );
        for (let used = 0; used < slots; used++) {
            const candidate = others[(round + used * step) % others.length];
            if (!selected.includes(candidate)) selected.push(candidate);
        }
        $persistentStore.write(String(round + 1), roundKey);
        const samples = [];

        function complete() {
            if (
                $config.getSelectedPolicy(transit) !== automatic ||
                $config.getSelectedPolicy(selection) !== initial
            ) {
                console.log(
                    "Transit selection changed during the measurement.",
                );
                finish("changed");
                return;
            }
            samples.sort((a, b) => a.milliseconds - b.milliseconds);
            if (!samples.length) {
                console.log("No transit download completed.");
                finish("unavailable");
                return;
            }
            const airport = samples.filter((item) => item.name !== "DIRECT");
            const eligible = airport.length ? airport : samples;
            const current = eligible.find((item) => item.name === initial);
            const best =
                current &&
                current.milliseconds <= eligible[0].milliseconds * 1.25
                    ? current
                    : eligible[0];
            if (
                best.name !== initial &&
                !$config.setSelectPolicy(selection, best.name)
            ) {
                console.log("Could not select the measured transit.");
                finish("failed");
                return;
            }
            if ($config.getSelectedPolicy(selection) !== best.name) {
                console.log("The selected transit is not currently active.");
                finish("failed");
                return;
            }
            $persistentStore.write(
                JSON.stringify({
                    time: Date.now(),
                    status: "ok",
                    selected: best.name,
                    samples,
                }),
                resultKey,
            );
            console.log(
                "Selected transit " +
                    best.name +
                    " in " +
                    best.milliseconds +
                    " ms.",
            );
            finish();
        }

        function next(index) {
            if (
                index >= selected.length ||
                $config.getSelectedPolicy(transit) !== automatic
            ) {
                complete();
                return;
            }
            const name = selected[index];
            if (!$config.setSelectPolicy(probe, name)) {
                next(index + 1);
                return;
            }
            const start = Date.now();
            $httpClient.get(
                {
                    url: probeUrl,
                    node: probe,
                    timeout: 10000,
                    "binary-mode": true,
                    headers: {
                        Range: "bytes=0-" + (bytes - 1),
                        "Accept-Encoding": "identity",
                        "Cache-Control": "no-cache",
                    },
                },
                function (error, response, data) {
                    if (
                        !error &&
                        response &&
                        response.status === 206 &&
                        data &&
                        data.byteLength === bytes
                    ) {
                        samples.push({
                            name,
                            milliseconds: Math.max(1, Date.now() - start),
                        });
                    }
                    next(index + 1);
                },
            );
        }
        next(0);
    });
})();
