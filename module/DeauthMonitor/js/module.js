registerController("DeauthMonitorController", ['$api', '$scope', '$interval', function($api, $scope, $interval) {
    var REASONS = {
        1: "unspecified", 2: "previous authentication not valid", 3: "station is leaving",
        4: "inactivity", 5: "access point is overloaded", 6: "not authenticated",
        7: "not associated", 8: "station is leaving", 9: "not authenticated",
        14: "MIC failure", 15: "4-way handshake timeout", 16: "group key timeout",
        23: "802.1X failed", 34: "poor channel conditions"
    };
    var MITIGATIONS = {
        none: "802.11w is off. Set it to 'required', or use WPA3, if all clients support it.",
        capable: "802.11w is optional. Set it to 'required', because other clients are still vulnerable.",
        required: "802.11w is required, so clients ignore forged frames. Look for interference or a client fault.",
        unknown: "No beacon was received. Make sure that 802.11w is 'required' on the access point."
    };
    var busy = false;

    $scope.loaded = false;
    $scope.working = false;
    $scope.running = false;
    $scope.channel = 0;
    $scope.state = null;
    $scope.config = {bssids: [], threshold: 10};
    $scope.form = {threshold: 10};
    $scope.error = "";

    $scope.reason = function(event) {
        if (event.protected) return "encrypted";
        return event.reason === null ? "-" : event.reason + " (" + (REASONS[event.reason] || "other") + ")";
    };
    $scope.mitigation = function(alert) { return MITIGATIONS[alert.pmf]; };
    $scope.time = function(item) { return new Date(Date.now() - item.age * 1000).toLocaleTimeString(); };
    $scope.client = function(mac) { return mac === "ff:ff:ff:ff:ff:ff" ? "all clients" : mac; };
    $scope.targets = function(alert) {
        return (alert.broadcast ? ["all clients"] : []).concat(alert.clients).join(", ");
    };
    $scope.isWatched = function(bssid) { return $scope.config.bssids.indexOf(bssid) !== -1; };
    // A frame without a signal level is a frame that the Pineapple itself sent.
    $scope.isOwn = function(ap) { return ap.signal === null; };
    $scope.isHeard = function(bssid) {
        return !!$scope.state && $scope.state.aps.some(function(ap) {
            return ap.bssid === bssid && ap.age < 30;
        });
    };

    $scope.refresh = function() {
        if (busy) return;
        busy = true;
        $api.request({module: "DeauthMonitor", action: "getStatus"}, function(response) {
            busy = false;
            if (response.error !== undefined) {
                $scope.error = response.error;
                return;
            }
            $scope.error = (response.state && response.state.error) || "";
            $scope.running = response.running;
            $scope.channel = response.channel;
            $scope.state = response.state;
            $scope.config = response.config;
            if (!$scope.loaded) $scope.form.threshold = response.config.threshold;
            $scope.loaded = true;
        });
    };

    function send(data) {
        $scope.working = true;
        data.module = "DeauthMonitor";
        $api.request(data, function(response) {
            $scope.working = false;
            if (response.error !== undefined) $scope.error = response.error;
            else $scope.refresh();
        });
    }

    $scope.start = function() { send({action: "start"}); };
    $scope.stop = function() { send({action: "stop"}); };
    $scope.clear = function() { send({action: "clear"}); };
    $scope.saveThreshold = function() {
        send({action: "setConfig", bssids: $scope.config.bssids, threshold: $scope.form.threshold});
    };
    $scope.toggle = function(bssid) {
        var bssids = $scope.isWatched(bssid)
            ? $scope.config.bssids.filter(function(item) { return item !== bssid; })
            : $scope.config.bssids.concat([bssid]);
        send({action: "setConfig", bssids: bssids, threshold: $scope.config.threshold});
    };
    $scope.download = function() {
        $api.request({module: "DeauthMonitor", action: "getLog"}, function(response) {
            if (response.error !== undefined) {
                $scope.error = response.error;
                return;
            }
            var link = document.createElement("a");
            link.href = URL.createObjectURL(new Blob([response.log], {type: "application/json"}));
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
