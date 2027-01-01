<?php namespace pineapple;

class InternetUplink extends Module
{
    const FOLDER = '/tmp/wifiuplink';
    const PID_FILE = '/var/run/wifiuplink.pid';
    const SCRIPT = '/pineapple/modules/InternetUplink/scripts/uplink.py';

    public function route()
    {
        switch ($this->request->action) {
            case 'getStatus':
                $this->getStatus();
                break;
            case 'scan':
                $this->scan();
                break;
            case 'connect':
                $this->connect();
                break;
            case 'reconnect':
                $this->startJob('reconnect', 'connecting');
                break;
            case 'disconnect':
                $this->startJob('disconnect', 'disconnecting');
                break;
            case 'check':
                $this->startJob('check');
                break;
            default:
                $this->error = 'Unknown action';
        }
    }

    private function isBusy()
    {
        $pid = (int) @file_get_contents(self::PID_FILE);
        $command = $pid > 1 ? (string) @file_get_contents("/proc/{$pid}/cmdline") : '';
        return strpos($command, 'InternetUplink/scripts/uplink.py') !== false;
    }

    private function getStatus()
    {
        $state = json_decode((string) @file_get_contents(self::FOLDER . '/state.json'), true);
        $link = json_decode((string) shell_exec('ubus call network.interface.wwan status 2>/dev/null'), true);
        $station = (string) shell_exec('iw dev wlan0-sta link 2>/dev/null');
        $address = isset($link['ipv4-address'][0]['address']) ? $link['ipv4-address'][0]['address'] : '';
        $this->response = array(
            'busy' => $this->isBusy(),
            'state' => $state,
            'configured' => trim((string) shell_exec('uci -q get wireless.uplink.ssid')),
            'paused' => trim((string) shell_exec('uci -q get wireless.uplink.disabled')) === '1',
            'connected' => strpos($station, 'Connected to') === 0 && $address !== '',
            'signal' => preg_match('/signal: (-?\d+)/', $station, $match) ? (int) $match[1] : null,
            'address' => $address,
            'seconds' => isset($link['uptime']) ? (int) $link['uptime'] : 0,
            'channel' => preg_match('/channel (\d+)/', (string) shell_exec('iw dev wlan0 info 2>/dev/null'), $match)
                ? (int) $match[1] : 0
        );
    }

    private function scan()
    {
        if ($this->isBusy()) {
            $this->error = 'A different task is in progress';
            return;
        }
        $networks = json_decode((string) shell_exec('/usr/bin/python ' . self::SCRIPT . ' scan 2>/dev/null'), true);
        if (!is_array($networks)) {
            $this->error = 'The scan failed. Try again';
            return;
        }
        $this->response = array('networks' => $networks);
    }

    private function connect()
    {
        if ($this->isBusy()) {
            $this->error = 'A different task is in progress';
            return;
        }
        $request = array();
        foreach (array('ssid', 'key', 'encryption', 'channel') as $name) {
            $request[$name] = isset($this->request->$name) ? $this->request->$name : null;
        }
        @mkdir(self::FOLDER, 0700);
        $old = umask(0077);
        file_put_contents(self::FOLDER . '/request.json', json_encode($request));
        umask($old);
        $this->startJob('connect', 'connecting');
    }

    private function startJob($command, $phase = null)
    {
        if ($this->isBusy()) {
            $this->error = 'A different task is in progress';
            return;
        }
        if ($phase !== null) {
            // The program needs a moment to start, so do not show the old result.
            @mkdir(self::FOLDER, 0700);
            file_put_contents(self::FOLDER . '/state.json', json_encode(array('phase' => $phase)));
        }
        @unlink(self::PID_FILE);
        exec('start-stop-daemon -S -b -m -p ' . self::PID_FILE
            . ' -x /usr/bin/python -- ' . self::SCRIPT . ' ' . $command);
        $this->response = array('success' => true);
    }
}
