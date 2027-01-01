<?php namespace pineapple;

class HttpMonitor extends Module
{
    const FOLDER = '/tmp/httpmonitor';
    const PID_FILE = '/var/run/httpmonitor.pid';
    const SCRIPT = '/pineapple/modules/HttpMonitor/scripts/sniff.py';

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
            case 'clear':
                $this->clear();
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
        return strpos($command, 'HttpMonitor/scripts/sniff.py') !== false ? $pid : 0;
    }

    private function getStatus()
    {
        $state = json_decode((string) @file_get_contents(self::FOLDER . '/state.json'), true);
        $this->response = array('running' => $this->pid() !== 0, 'state' => $state);
    }

    private function start()
    {
        if (!$this->pid()) {
            @unlink(self::FOLDER . '/state.json');
            @unlink(self::PID_FILE);
            exec('start-stop-daemon -S -b -m -p ' . self::PID_FILE
                . ' -x /usr/bin/python -- ' . escapeshellarg(self::SCRIPT));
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

    private function clear()
    {
        $pid = $this->pid();
        if ($pid) {
            exec("kill -HUP {$pid}");
        } else {
            @unlink(self::FOLDER . '/state.json');
        }
        $this->response = array('success' => true);
    }
}
