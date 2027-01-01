registerController("InternetUplinkController", ['$api', '$scope', '$interval', '$timeout', function($api, $scope, $interval, $timeout) {
    var loading = false, grace = 0;

    $scope.status = null;
    $scope.networks = null;
    $scope.scanning = false;
    $scope.sending = false;
    $scope.selected = null;
    $scope.form = {key: "", show: false};
    $scope.error = "";

    $scope.working = function() {
        return $scope.sending || $scope.scanning || !$scope.status || $scope.status.busy;
    };
    $scope.phase = function() {
        return ($scope.status && $scope.status.state && $scope.status.state.phase) || "idle";
    };
    $scope.label = function() {
        if (!$scope.status) return "Loading";
        if ($scope.status.busy) {
            return {connecting: "Connecting", restoring: "Restoring", disconnecting: "Disconnecting"}[$scope.phase()] || "Testing";
        }
        if ($scope.status.connected) return "Connected";
        return $scope.status.paused ? "Paused" : $scope.status.configured ? "Connection lost" : "Not connected";
    };
    // The usual limits for 2.4 GHz: -67 dBm is sufficient for video and calls.
    $scope.quality = function(signal) {
        if (signal >= -55) return {bars: 4, label: "Excellent"};
        if (signal >= -67) return {bars: 3, label: "Good"};
        if (signal >= -75) return {bars: 2, label: "Fair"};
        if (signal >= -82) return {bars: 1, label: "Weak"};
        return {bars: 0, label: "Very weak"};
    };
    $scope.internet = function() {
        var value = $scope.status && $scope.status.state && $scope.status.state.internet;
        return {yes: "Available", no: "Not available", portal: "Login page detected"}[value] || "Not tested";
    };
    $scope.duration = function(seconds) {
        var hours = Math.floor(seconds / 3600), minutes = Math.floor(seconds % 3600 / 60);
        return hours ? hours + " h " + minutes + " min" : minutes ? minutes + " min" : seconds + " s";
    };

    $scope.refresh = function() {
        if (loading) return;
        loading = true;
        $api.request({module: "InternetUplink", action: "getStatus"}, function(response) {
            loading = false;
            if (response.error !== undefined) {
                // The network restarts during a change, so ignore short interruptions.
                if (++grace > 5) $scope.error = response.error;
                return;
            }
            if (grace > 5) $scope.error = "";
            grace = 0;
            $scope.status = response;
        });
    };

    $scope.scan = function() {
        $scope.scanning = true;
        $scope.selected = null;
        $scope.error = "";
        $api.request({module: "InternetUplink", action: "scan"}, function(response) {
            $scope.scanning = false;
            if (response.error !== undefined) $scope.error = response.error;
            else $scope.networks = response.networks;
        });
    };
    $scope.select = function(network) {
        $scope.selected = network;
        $scope.form = {key: "", show: false};
    };
    $scope.ready = function() {
        return $scope.selected && ($scope.selected.encryption === "none" || ($scope.form.key || "").length >= 8);
    };

    function send(data) {
        $scope.sending = true;
        $scope.error = "";
        data.module = "InternetUplink";
        $api.request(data, function(response) {
            if (response.error !== undefined) $scope.error = response.error;
            $timeout(function() {
                $scope.sending = false;
                $scope.refresh();
            }, 1000);
        });
    }

    $scope.connect = function() {
        var network = $scope.selected;
        send({action: "connect", ssid: network.ssid, encryption: network.encryption, channel: network.channel,
              key: network.encryption === "none" ? null : $scope.form.key});
        $scope.selected = null;
        $scope.form.key = "";
    };
    $scope.reconnect = function() { send({action: "reconnect"}); };
    $scope.disconnect = function() { send({action: "disconnect"}); };
    $scope.check = function() { send({action: "check"}); };

    $scope.refresh();
    var timer = $interval($scope.refresh, 3000);
    $scope.$on("$destroy", function() { $interval.cancel(timer); });
}]);
