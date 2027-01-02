<?php namespace pineapple;

class DeauthMonitor extends Module
{
    const FOLDER = '/tmp/deauthmon';
    const PID_FILE = '/var/run/deauthmon.pid';
    const MAC = '/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/D';

    public function route()
    {
        switch ($this->request->action) {
            case 'getStatus':
                $this->getStatus();
                break;
            case 'start':
                $this->start();
                break;
            case 'stop':
                $this->stop();
                break;
            case 'setConfig':
                $this->setConfig();
                break;
            case 'clear':
                $this->clear();
                break;
            case 'getLog':
                $this->getLog();
                break;
            default:
                $this->error = 'Unknown action';
        }
    }

    private function pid()
    {
        $pid = (int) @file_get_contents(self::PID_FILE);
        if ($pid < 2) {
            return 0;
        }
        $command = (string) @file_get_contents("/proc/{$pid}/cmdline");
        return strpos($command, 'DeauthMonitor/scripts/monitor.py') !== false ? $pid : 0;
    }

    private function readJson($name, $default)
    {
        $data = json_decode((string) @file_get_contents(self::FOLDER . "/{$name}"), true);
        return is_array($data) ? $data : $default;
    }

    private function config()
    {
        return $this->readJson('config.json', array('mode' => 'scan', 'threshold' => 10));
    }

    private function getStatus()
    {
        $this->response = array(
            'running' => $this->pid() !== 0,
            'channel' => (int) exec("iw dev wlan0 info | sed -n 's/.*channel \\([0-9]*\\).*/\\1/p'"),
            'config' => $this->config(),
            'state' => $this->readJson('state.json', null)
        );
    }

    private function start()
    {
        if (!$this->pid()) {
            @mkdir(self::FOLDER, 0700);
            @unlink(self::FOLDER . '/state.json');
            @unlink(self::PID_FILE);
            $script = escapeshellarg('/pineapple/modules/DeauthMonitor/scripts/monitor.py');
            exec('start-stop-daemon -S -b -m -p ' . self::PID_FILE . " -x /usr/bin/python -- {$script}");
        }
        $this->response = array('success' => true);
    }

    private function stop()
    {
        $pid = $this->pid();
        if ($pid) {
            exec("kill -TERM {$pid}");
            for ($i = 0; $i < 30 && $this->pid(); $i++) {
                usleep(100000);
            }
        }
        $this->response = array('success' => $this->pid() === 0);
    }

    private function setConfig()
    {
        $threshold = isset($this->request->threshold) ? (int) $this->request->threshold : 10;
        if ($threshold < 1 || $threshold > 1000) {
            $this->error = 'The threshold must be 1 to 1000';
            return;
        }
        $mode = 'scan';
        if (isset($this->request->mode)) {
            if ($this->request->mode === 'attack') {
                $mode = 'attack';
            } elseif ($this->request->mode === 'watch') {
                $mode = 'watch';
            }
        }
        $nonce = isset($this->request->nonce) ? (int) $this->request->nonce : 0;
        $config = array('mode' => $mode, 'threshold' => $threshold, 'nonce' => $nonce);
        if ($mode === 'scan') {
            $channel = isset($this->request->channel) ? (int) $this->request->channel : 0;
            if ($channel !== 0) {
                if ($channel < 1 || $channel > 13) {
                    $this->error = 'The channel must be 1 to 13';
                    return;
                }
                $config['channel'] = $channel;
            }
        } else {
            $bssid = isset($this->request->bssid) ? strtolower((string) $this->request->bssid) : '';
            if ($bssid !== '' && !preg_match(self::MAC, $bssid)) {
                $this->error = 'The BSSID is not valid';
                return;
            }
            if ($bssid !== '') {
                $config['bssid'] = $bssid;
            }
            $channel = isset($this->request->channel) ? (int) $this->request->channel : 0;
            if ($channel !== 0) {
                if ($channel < 1 || $channel > 13) {
                    $this->error = 'The channel must be 1 to 13';
                    return;
                }
                $config['channel'] = $channel;
            }
            $ip = isset($this->request->target_ip) ? trim((string) $this->request->target_ip) : '';
            if ($ip !== '') {
                if (!preg_match('/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/', $ip, $octets)
                    || max($octets) > 255) {
                    $this->error = 'The target IP is not valid';
                    return;
                }
                $config['target_ip'] = $ip;
            }
            $mac = isset($this->request->target_mac) ? strtolower((string) $this->request->target_mac) : '';
            if ($mac !== '') {
                if (!preg_match(self::MAC, $mac)) {
                    $this->error = 'The target MAC is not valid';
                    return;
                }
                $config['target_mac'] = $mac;
            }
            if (!isset($config['bssid']) && !isset($config['channel'])
                && !isset($config['target_ip']) && !isset($config['target_mac'])) {
                $this->error = 'Choose a network, a channel, or a target';
                return;
            }
            if ($mode === 'attack') {
                $burst = isset($this->request->burst) ? (int) $this->request->burst : 0;
                if ($burst < 0 || $burst > 1000000) {
                    $this->error = 'The burst must be 0 to 1000000';
                    return;
                }
                $rate = isset($this->request->rate) ? (int) $this->request->rate : 20;
                if ($rate < 1 || $rate > 500) {
                    $this->error = 'The rate must be 1 to 500 frames per second';
                    return;
                }
                $reason = isset($this->request->reason) ? (int) $this->request->reason : 7;
                if ($reason < 0 || $reason > 65535) {
                    $this->error = 'The reason code is not valid';
                    return;
                }
                $config['burst'] = $burst;
                $config['rate'] = $rate;
                $config['reason'] = $reason;
            }
        }
        @mkdir(self::FOLDER, 0700);
        file_put_contents(self::FOLDER . '/config.json', json_encode($config), LOCK_EX);
        $this->response = array('success' => true, 'config' => $config);
    }

    private function clear()
    {
        @unlink(self::FOLDER . '/log.jsonl');
        @unlink(self::FOLDER . '/log.jsonl.1');
        $pid = $this->pid();
        if ($pid) {
            exec("kill -HUP {$pid}");
        } else {
            @unlink(self::FOLDER . '/state.json');
        }
        $this->response = array('success' => true);
    }

    private function getLog()
    {
        $this->response = array('log' => @file_get_contents(self::FOLDER . '/log.jsonl.1')
            . @file_get_contents(self::FOLDER . '/log.jsonl'));
    }
}
