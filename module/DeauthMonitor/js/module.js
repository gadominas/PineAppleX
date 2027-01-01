registerController("DeauthMonitorController", ['$api', '$scope', '$interval', function($api, $scope, $interval) {
    var busy = false;

    $scope.loaded = false;
    $scope.working = false;
    $scope.running = false;
    $scope.error = "";
    $scope.state = null;
    $scope.config = {mode: "scan"};
    $scope.channel = null;
    $scope.form = {threshold: 10};
    $scope.selected = null;     // the access point that the user chose in the wizard

    // Show the monitor view while the last state is a watch, even after a stop,
    // so the alerts and the log stay on the page.
    $scope.watching = function() {
        return $scope.state && $scope.state.mode === "watch";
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
        return {action: "setConfig", mode: "scan", nonce: Date.now(), threshold: $scope.form.threshold};
    }

    // Write the scan config first, then make sure the daemon runs (start is a
    // no-op when it already runs, and relaunches it if it stopped).
    $scope.scan = function() {
        $scope.selected = null;
        act(scanConfig(), function() { act({action: "start"}); });
    };
    $scope.select = function(ap) { $scope.selected = ap; };
    $scope.cancelSelect = function() { $scope.selected = null; };
    $scope.watch = function() {
        act({action: "setConfig", mode: "watch", bssid: $scope.selected.bssid,
             threshold: $scope.form.threshold, nonce: Date.now()}, function() { act({action: "start"}); });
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
