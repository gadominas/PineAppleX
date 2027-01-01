registerController("WifiSessionsController", ['$api', '$scope', '$interval', function($api, $scope, $interval) {
    var busy = false;

    $scope.loaded = false;
    $scope.working = false;
    $scope.running = false;
    $scope.state = null;
    $scope.error = "";

    $scope.bytes = function(value) {
        var units = ["B", "KB", "MB", "GB", "TB"], index = 0;
        value = value || 0;
        while (value >= 1000 && index < units.length - 1) {
            value /= 1000;
            index++;
        }
        return (index === 0 ? value : value.toFixed(1)) + " " + units[index];
    };
    $scope.duration = function(seconds) {
        var hours = Math.floor(seconds / 3600), minutes = Math.floor(seconds % 3600 / 60);
        if (hours) return hours + " h " + minutes + " min";
        return minutes ? minutes + " min " + seconds % 60 + " s" : seconds + " s";
    };
    $scope.ended = function(session) {
        return new Date(Date.now() - session.ended_ago * 1000).toLocaleTimeString();
    };
    $scope.sum = function(field) {
        return (($scope.state && $scope.state.active) || []).reduce(function(total, session) {
            return total + session[field];
        }, 0);
    };

    $scope.refresh = function() {
        if (busy) return;
        busy = true;
        $api.request({module: "WifiSessions", action: "getStatus"}, function(response) {
            busy = false;
            if (response.error !== undefined) {
                $scope.error = response.error;
                return;
            }
            $scope.error = (response.state && response.state.error) || "";
            $scope.running = response.running;
            $scope.state = response.state;
            $scope.loaded = true;
        });
    };

    $scope.send = function(action) {
        $scope.working = true;
        $api.request({module: "WifiSessions", action: action}, function(response) {
            $scope.working = false;
            if (response.error !== undefined) $scope.error = response.error;
            else $scope.refresh();
        });
    };

    $scope.download = function() {
        var columns = ["status", "host", "mac", "ip", "ssid", "seconds", "down", "up", "signal", "ended", "sites"];
        // A device selects its own name, so do not let a spreadsheet run it as a formula.
        function cell(value) {
            var text = value === null || value === undefined ? "" : String(value);
            if (typeof value === "string" && /^[=+\-@\t\r]/.test(text)) text = "'" + text;
            return '"' + text.replace(/"/g, '""') + '"';
        }
        function row(status) {
            return function(session) {
                var end = status === "ended" ? new Date(Date.now() - session.ended_ago * 1000).toISOString() : "";
                return columns.map(function(name) {
                    if (name === "status") return cell(status);
                    if (name === "ended") return cell(end);
                    if (name === "sites") return cell((session.sites || []).join(" "));
                    return cell(session[name]);
                }).join(",");
            };
        }
        var lines = [columns.join(",")]
            .concat($scope.state.active.map(row("connected")), $scope.state.ended.map(row("ended")));
        var link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([lines.join("\r\n") + "\r\n"], {type: "text/csv"}));
        link.download = "wifi-sessions.csv";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
    };

    $scope.refresh();
    var timer = $interval($scope.refresh, 3000);
    $scope.$on("$destroy", function() { $interval.cancel(timer); });
}]);
