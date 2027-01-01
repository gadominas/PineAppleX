registerController("HttpMonitorController", ['$api', '$scope', '$interval', function($api, $scope, $interval) {
    var busy = false;

    $scope.loaded = false;
    $scope.working = false;
    $scope.running = false;
    $scope.live = true;
    $scope.state = null;
    $scope.error = "";
    $scope.filter = {text: "", pages: "pages", scheme: "", method: "", hideLocal: true};
    $scope.shown = [];
    var LIMIT = 300;

    $scope.time = function(request) {
        return new Date(Date.now() - request.ago * 1000).toLocaleTimeString();
    };
    $scope.url = function(request) {
        return (request.host || request.ip) + request.path;
    };

    function matches(request) {
        return ($scope.filter.pages !== "pages" || request.page) && matchesRest(request);
    }

    function matchesRest(request) {
        if ($scope.filter.scheme && request.scheme !== $scope.filter.scheme) return false;
        if ($scope.filter.method && request.method !== $scope.filter.method) return false;
        if ($scope.filter.hideLocal && request.ip === "172.16.42.1") return false;
        var text = $scope.filter.text.toLowerCase().trim();
        if (!text) return true;
        var hay = [request.host, request.path, request.ip, request.device, request.mac, request.ua]
            .join(" ").toLowerCase();
        return text.split(/\s+/).every(function(word) { return hay.indexOf(word) !== -1; });
    }

    $scope.apply = function() {
        var requests = ($scope.state && $scope.state.requests) || [];
        var rest = requests.filter(matchesRest);
        $scope.shown = rest.filter(matches).slice(0, LIMIT);
        $scope.hidden = rest.length - rest.filter(matches).length;
    };
    $scope.truncated = function() {
        var requests = ($scope.state && $scope.state.requests) || [];
        return requests.filter(matches).length > LIMIT;
    };

    $scope.refresh = function() {
        if (busy || (!$scope.live && $scope.loaded)) return;
        busy = true;
        $api.request({module: "HttpMonitor", action: "getStatus"}, function(response) {
            busy = false;
            if (response.error !== undefined) {
                $scope.error = response.error;
                return;
            }
            $scope.error = (response.state && response.state.error) || "";
            $scope.running = response.running;
            $scope.state = response.state;
            $scope.loaded = true;
            $scope.apply();
        });
    };

    function send(action) {
        $scope.working = true;
        $api.request({module: "HttpMonitor", action: action}, function(response) {
            $scope.working = false;
            if (response.error !== undefined) $scope.error = response.error;
            else { $scope.live = true; $scope.refresh(); }
        });
    }
    $scope.start = function() { send("start"); };
    $scope.stop = function() { send("stop"); };
    $scope.clear = function() { send("clear"); };

    $scope.download = function() {
        var columns = ["time", "client", "mac", "ip", "likely_page", "scheme", "method", "host", "path", "hits", "user_agent"];
        function cell(value) {
            var text = value === null || value === undefined ? "" : String(value);
            if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
            return '"' + text.replace(/"/g, '""') + '"';
        }
        var rows = ($scope.state.requests || []).filter(matches).map(function(r) {
            return [new Date(Date.now() - r.ago * 1000).toISOString(), r.device, r.mac, r.ip,
                    r.page ? "yes" : "no", r.scheme, r.method || "encrypted", r.host, r.path, r.hits, r.ua].map(cell).join(",");
        });
        var blob = new Blob([[columns.join(",")].concat(rows).join("\r\n") + "\r\n"], {type: "text/csv"});
        var link = document.createElement("a");
        link.href = URL.createObjectURL(blob);
        link.download = "http-traffic.csv";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
    };

    $scope.refresh();
    var timer = $interval($scope.refresh, 2000);
    $scope.$on("$destroy", function() { $interval.cancel(timer); });
}]);
