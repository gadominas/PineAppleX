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
        return $this->readJson('config.json', array('bssids' => array(), 'threshold' => 10));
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
        $bssids = isset($this->request->bssids) ? $this->request->bssids : null;
        $threshold = isset($this->request->threshold) ? (int) $this->request->threshold : 0;
        if (!is_array($bssids) || count($bssids) > 20 || $threshold < 1 || $threshold > 1000) {
            $this->error = 'The threshold must be 1 to 1000, with a maximum of 20 access points';
            return;
        }
        foreach ($bssids as $bssid) {
            if (!is_string($bssid) || !preg_match(self::MAC, $bssid)) {
                $this->error = 'A BSSID is not valid';
                return;
            }
        }
        @mkdir(self::FOLDER, 0700);
        $config = array('bssids' => array_values(array_unique($bssids)), 'threshold' => $threshold);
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
