registerController("DeauthMonitorController", ['$api', '$scope', '$interval', function($api, $scope, $interval) {
    var busy = false;

    $scope.loaded = false;
    $scope.working = false;
    $scope.running = false;
    $scope.error = "";
    $scope.state = null;
    $scope.config = {mode: "scan"};
    $scope.channel = null;
    $scope.form = {threshold: 10, target_mode: "channel", target_ip: "", target_mac: "",
                   channel: null, scan_channel: "", burst: 0, rate: 20, reason: 7};
    $scope.attackMode = false;   // the wizard's last step sends frames, not only listens
    $scope.selected = null;     // the access point that the user chose in the wizard
    $scope.grouping = "mac";    // group the clients list by mac (flat), ssid, or bssid
    $scope.clientView = [];     // the clients grouped, in a stable order (no flicker)

    // Show the monitor view while the last state is a watch or an attack, even
    // after a stop, so the alerts and the log stay on the page.
    $scope.watching = function() {
        return $scope.state && ($scope.state.mode === "watch" || $scope.state.mode === "attack");
    };

    // ---- read-only helpers for the page ----
    $scope.time = function(item) {
        return new Date(Date.now() - item.age * 1000).toLocaleTimeString();
    };
    $scope.apFor = function(bssid) {
        var found = null;
        (($scope.state && $scope.state.aps) || []).forEach(function(ap) {
            if (ap.bssid === bssid) found = ap;
        });
        return found;
    };
    $scope.targetName = function() {
        var ap = $scope.apFor($scope.state.target);
        return (ap && ap.ssid) || "the selected network";
    };
    $scope.heard = function() {
        var ap = $scope.apFor($scope.state.target);
        return ap && ap.age <= 30;
    };
    $scope.client = function(c) {
        return c === "ff:ff:ff:ff:ff:ff" ? "all clients (broadcast)" : c;
    };
    $scope.reason = function(e) {
        if (e.reason !== null && e.reason !== undefined) return "code " + e.reason;
        return e.protected ? "protected" : "-";
    };
    $scope.targets = function(a) {
        var names = a.clients.slice(0, 5).join(", ");
        if (a.broadcast) names = "all clients (broadcast)" + (names ? ", " + names : "");
        return names || "clients";
    };
    $scope.mitigation = function(a) {
        if (a.pmf === "required") return "This network requires 802.11w, so forged frames should fail. Check for a radio jammer.";
        if (a.pmf === "capable") return "This network supports 802.11w but does not require it. Set it to required, or use WPA3.";
        return "This network has no 802.11w. Set 802.11w to required, or use WPA3, to block forged frames.";
    };

    // ---- indicators ----
    $scope.phaseLabel = function() {
        var s = $scope.state;
        if (!s || !s.phase) return "";
        if (s.phase === "locating" && s.locate) {
            return "Locating target — channel " + (s.locate.channel || "?") + " of " + s.locate.total;
        }
        if (s.phase === "restarting") return "Restarting monitor";
        if (s.phase === "failed") return "Failed";
        if (s.phase === "scanning") return "Scanning";
        if (s.phase === "watching") return "Watching";
        if (s.phase === "attacking") return "Attacking";
        return s.phase;
    };
    $scope.phaseClass = function() {
        var s = $scope.state;
        if (!s) return "label-default";
        if (s.phase === "watching") return "label-success";
        if (s.phase === "attacking") return "label-danger";
        if (s.phase === "failed") return "label-danger";
        if (s.phase === "restarting" || s.phase === "locating") return "label-warning";
        return "label-info";
    };
    $scope.targetLabel = function() {
        var t = ($scope.state && $scope.state.target) || {};
        if (t.ip) return "IP " + t.ip + (t.mac ? " (" + t.mac + ")" : "");
        if (t.mac) return "MAC " + t.mac;
        if (t.bssid) return t.bssid;
        return "-";
    };

    // ---- the clients list: a stable order so the rows do not flicker ----
    // Each MAC keeps the order number that it got when the page first heard
    // it. A new client is added to the bottom, and the rows above it do not
    // move. The list can be grouped by the SSID that a client probes for, or
    // by its network. Grouping and ordering run once for each refresh, not in
    // the template, so Angular does not redraw the rows every digest.
    var clientSeq = {};          // mac -> order number
    var clientNext = 0;          // the next order number
    function groupLabel(key) {
        if (key !== "") return key;
        return $scope.grouping === "ssid" ? "(not probing)" : "(no network)";
    }
    function rebuildClients() {
        var clients = ($scope.state && $scope.state.clients) || [];
        var present = {};
        clients.forEach(function(c) {
            present[c.mac] = true;
            if (clientSeq[c.mac] === undefined) { clientSeq[c.mac] = clientNext; clientNext++; }
        });
        if (Object.keys(clientSeq).length > 500) {        // bound a long session
            Object.keys(clientSeq).forEach(function(mac) {
                if (!present[mac]) delete clientSeq[mac];
            });
        }
        var ordered = clients.slice().sort(function(a, b) {
            return clientSeq[a.mac] - clientSeq[b.mac];   // first heard, first shown
        });
        if ($scope.grouping === "mac") {
            $scope.clientView = ordered.length
                ? [{key: "all", header: false, clients: ordered}] : [];
            return;
        }
        var field = $scope.grouping === "ssid" ? "ssid" : "bssid";
        var groups = {}, order = [];
        ordered.forEach(function(c) {
            var key = c[field] || "";
            if (!groups[key]) {
                groups[key] = {key: "k:" + key, header: true,
                               label: groupLabel(key), clients: []};
                order.push(key);
            }
            groups[key].clients.push(c);
        });
        $scope.clientView = order.map(function(key) { return groups[key]; });
    }
    $scope.regroup = function() { rebuildClients(); };

    // ---- data ----
    $scope.refresh = function() {
        if (busy) return;
        busy = true;
        $api.request({module: "DeauthMonitor", action: "getStatus"}, function(r) {
            busy = false;
            if (r.error !== undefined) { $scope.error = r.error; return; }
            $scope.running = r.running;
            $scope.channel = r.channel;
            $scope.config = r.config || {mode: "scan"};
            $scope.state = r.state;
            $scope.loaded = true;
            rebuildClients();
        });
    };

    function act(payload, then) {
        $scope.working = true;
        payload.module = "DeauthMonitor";
        $api.request(payload, function(r) {
            $scope.working = false;
            if (r.error !== undefined) { $scope.error = r.error; return; }
            $scope.error = "";
            if (then) then(r); else $scope.refresh();
        });
    }

    function scanConfig() {
        var config = {action: "setConfig", mode: "scan", nonce: Date.now(),
                      threshold: $scope.form.threshold};
        // An empty choice keeps the radio on the channel of the Pineapple's own
        // Wi-Fi; a channel moves the radio and scans there instead.
        if ($scope.form.scan_channel) config.channel = $scope.form.scan_channel;
        return config;
    }

    // Write the scan config first, then make sure the daemon runs (start is a
    // no-op when it already runs, and relaunches it if it stopped).
    $scope.scan = function() {
        $scope.selected = null;
        act(scanConfig(), function() { act({action: "start"}); });
    };
    // Change the scan channel while a scan runs: restart it on the new channel.
    $scope.rescanChannel = function() { if ($scope.running) $scope.scan(); };
    $scope.select = function(ap) {
        $scope.selected = ap;
        if (!$scope.form.channel) $scope.form.channel = ap.channel;
    };
    $scope.cancelSelect = function() { $scope.selected = null; };

    // ---- the clients ----
    // The wizard: pick a client from the list as the target MAC.
    $scope.pickTarget = function(client) {
        $scope.form.target_mode = "mac";
        $scope.form.target_mac = client.mac;
    };
    // The monitor view: target a client directly. The monitor restarts on
    // the network of the client and watches it, or attacks it when the
    // attack options are on.
    $scope.targetClient = function(client) {
        var payload = {action: "setConfig",
                       mode: $scope.state.mode === "attack" ? "attack" : "watch",
                       threshold: $scope.form.threshold, nonce: Date.now(),
                       target_mac: client.mac};
        var bssid = client.bssid || ($scope.state.target && $scope.state.target.bssid);
        if (bssid) payload.bssid = bssid;
        if (payload.mode === "attack") {
            payload.burst = $scope.form.burst;
            payload.rate = $scope.form.rate;
            payload.reason = $scope.form.reason;
        }
        act(payload, function() { act({action: "start"}); });
    };

    // The wizard's last step. A target IP is resolved by the monitor: it
    // finds the channel that the IP uses and restarts the capture there.
    // A target channel moves the radio and watches everything on it, or one
    // network when the user also selected one. A target MAC is attacked
    // directly. With the attack switch on, the monitor also transmits
    // deauthentication frames at the target.
    $scope.start = function() {
        var payload = {action: "setConfig",
                       mode: $scope.attackMode ? "attack" : "watch",
                       threshold: $scope.form.threshold, nonce: Date.now()};
        if ($scope.form.target_mode === "ip") {
            payload.target_ip = $scope.form.target_ip;
        } else if ($scope.form.target_mode === "mac") {
            payload.target_mac = $scope.form.target_mac;
        } else {
            payload.channel = $scope.form.channel;
            if ($scope.selected) payload.bssid = $scope.selected.bssid;
        }
        if ($scope.attackMode) {
            payload.burst = $scope.form.burst;
            payload.rate = $scope.form.rate;
            payload.reason = $scope.form.reason;
        }
        act(payload, function() { act({action: "start"}); });
    };
    $scope.changeTarget = function() { $scope.scan(); };
    $scope.stop = function() { act({action: "stop"}); };
    $scope.clear = function() { act({action: "clear"}); };

    $scope.download = function() {
        $api.request({module: "DeauthMonitor", action: "getLog"}, function(r) {
            var blob = new Blob([r.log || ""], {type: "application/x-ndjson"});
            var link = document.createElement("a");
            link.href = URL.createObjectURL(blob);
            link.download = "deauth-log.jsonl";
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
        });
    };

    $scope.refresh();
    var timer = $interval($scope.refresh, 2000);
    $scope.$on("$destroy", function() { $interval.cancel(timer); });
}]);
