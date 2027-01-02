package api

import (
	"context"
	"crypto/tls"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var sysMetricsStart = time.Now()

type sysMetricsSample struct {
	cpuIdle, cpuTotal float64
	rx, tx            uint64
	at                time.Time
}

var (
	sysMetricsMu   sync.Mutex
	sysMetricsPrev *sysMetricsSample
)

func round1(v float64) float64 { return math.Round(v*10) / 10 }

func readProcTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func procCPUTimes() (idle, total float64) {
	txt := readProcTrim("/proc/stat")
	line := strings.SplitN(txt, "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return 0, 0
	}
	for i, s := range fields[1:] {
		n, _ := strconv.ParseFloat(s, 64)
		total += n
		if i == 3 || i == 4 {
			idle += n
		}
	}
	return idle, total
}

func procNetBytes() (rx, tx uint64) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		if name == "" || name == "lo" {
			continue
		}
		f := strings.Fields(line[idx+1:])
		if len(f) < 9 {
			continue
		}
		r, _ := strconv.ParseUint(f[0], 10, 64)
		t, _ := strconv.ParseUint(f[8], 10, 64)
		rx += r
		tx += t
	}
	return rx, tx
}

func procUptimeSec() float64 {
	txt := readProcTrim("/proc/uptime")
	f := strings.Fields(txt)
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func procLoadAvg() (float64, float64, float64) {
	f := strings.Fields(readProcTrim("/proc/loadavg"))
	if len(f) < 3 {
		return 0, 0, 0
	}
	a, _ := strconv.ParseFloat(f[0], 64)
	b, _ := strconv.ParseFloat(f[1], 64)
	c, _ := strconv.ParseFloat(f[2], 64)
	return a, b, c
}

func procMemInfo() map[string]uint64 {
	out := map[string]uint64{}
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		f := strings.Fields(line[idx+1:])
		if len(f) == 0 {
			continue
		}
		n, _ := strconv.ParseUint(f[0], 10, 64)
		out[key] = n * 1024
	}
	return out
}

func procDiskUsage(path string) (total, used, avail uint64, pcent string) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, 0, ""
	}
	bsize := uint64(st.Bsize)
	total = st.Blocks * bsize
	avail = st.Bavail * bsize
	used = (st.Blocks - st.Bfree) * bsize
	denom := used + avail
	if denom > 0 {
		pcent = fmt.Sprintf("%d%%", int(math.Ceil(float64(used)*100/float64(denom))))
	}
	return total, used, avail, pcent
}

func procRSSBytes() uint64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	pages, _ := strconv.ParseUint(f[1], 10, 64)
	return pages * uint64(os.Getpagesize())
}

func systemServiceState(unit string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
	s := strings.TrimSpace(string(out))
	if err != nil && s == "" {
		return "inactive"
	}
	if s == "" {
		return "unknown"
	}
	return s
}

func systemServiceStates(units []string) []any {
	out := []any{}
	for _, u := range units {
		out = append(out, map[string]any{"name": u, "state": systemServiceState(u)})
	}
	return out
}

func procListeningPorts() map[int]bool {
	out := map[int]bool{}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			if strings.ToUpper(f[3]) != "0A" {
				continue
			}
			addr := f[1]
			idx := strings.LastIndexByte(addr, ':')
			if idx < 0 {
				continue
			}
			p, err := strconv.ParseInt(addr[idx+1:], 16, 32)
			if err == nil {
				out[int(p)] = true
			}
		}
	}
	return out
}

func collectServerMetrics() map[string]any {
	now := time.Now()
	cores := runtime.NumCPU()
	load1, load5, load15 := procLoadAvg()

	sysMetricsMu.Lock()
	prev := sysMetricsPrev
	sysMetricsMu.Unlock()

	idle, total := procCPUTimes()
	if prev == nil {
		time.Sleep(120 * time.Millisecond)
		idle, total = procCPUTimes()
	}
	nbRx, nbTx := procNetBytes()

	var cpuPct any = nil
	rxRate, txRate := 0.0, 0.0
	sysMetricsMu.Lock()
	if sysMetricsPrev != nil {
		p := sysMetricsPrev
		if total > p.cpuTotal && total-p.cpuTotal > 0 {
			dTotal := total - p.cpuTotal
			dIdle := idle - p.cpuIdle
			v := math.Round(math.Max(0, math.Min(100, (1-dIdle/dTotal)*100))*10) / 10
			cpuPct = v
		}
		dt := now.Sub(p.at).Seconds()
		if dt > 0.5 && nbRx >= p.rx && nbTx >= p.tx {
			rxRate = math.Max(0, math.Round(float64(nbRx-p.rx)/dt))
			txRate = math.Max(0, math.Round(float64(nbTx-p.tx)/dt))
		}
	}
	sysMetricsPrev = &sysMetricsSample{cpuIdle: idle, cpuTotal: total, rx: nbRx, tx: nbTx, at: now}
	sysMetricsMu.Unlock()

	mem := procMemInfo()
	totalMem := mem["MemTotal"]
	availMem := mem["MemAvailable"]
	if availMem == 0 {
		availMem = mem["MemFree"]
	}
	usedMem := uint64(0)
	if totalMem > availMem {
		usedMem = totalMem - availMem
	}
	memPct := 0.0
	if totalMem > 0 {
		memPct = round1(float64(usedMem) / float64(totalMem) * 100)
	}
	swapTotal := mem["SwapTotal"]
	swapFree := mem["SwapFree"]
	swapUsed := uint64(0)
	if swapTotal > swapFree {
		swapUsed = swapTotal - swapFree
	}
	swapPct := 0.0
	if swapTotal > 0 {
		swapPct = round1(float64(swapUsed) / float64(swapTotal) * 100)
	}
	dTotal, dUsed, dAvail, dPcent := procDiskUsage("/")

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	pid := os.Getpid()
	procUp := math.Floor(time.Since(sysMetricsStart).Seconds())

	rel := readProcTrim("/proc/sys/kernel/osrelease")
	platform := runtime.GOOS
	if rel != "" {
		platform += " " + rel
	}
	arch := runtime.GOARCH
	switch arch {
	case "amd64":
		arch = "x64"
	case "386":
		arch = "ia32"
	case "arm64":
		arch = "arm64"
	}

	loadPct := 0.0
	if cores > 0 {
		loadPct = round1(load1 / float64(cores) * 100)
	}

	ports := []any{}
	listening := procListeningPorts()
	for _, p := range []struct {
		name string
		port int
	}{{"csh-api", 8787}, {"csh-stats", 8788}} {
		ports = append(ports, map[string]any{"name": p.name, "port": p.port, "listening": listening[p.port]})
	}

	host, _ := os.Hostname()
	return map[string]any{
		"ok": true, "at": now.UnixMilli(), "host": host, "platform": platform, "arch": arch,
		"cores": cores, "uptimeSec": int64(math.Floor(procUptimeSec())),
		"load": map[string]any{"m1": load1, "m5": load5, "m15": load15}, "loadPct": loadPct,
		"cpuPct": cpuPct,
		"mem":    map[string]any{"total": totalMem, "used": usedMem, "free": availMem, "pct": memPct},
		"swap":   map[string]any{"total": swapTotal, "used": swapUsed, "pct": swapPct},
		"disk":   map[string]any{"total": dTotal, "used": dUsed, "avail": dAvail, "pcent": dPcent},
		"net":    map[string]any{"rxRate": rxRate, "txRate": txRate, "rxTotal": nbRx, "txTotal": nbTx},
		"proc": map[string]any{
			"rss": procRSSBytes(), "heapUsed": ms.HeapAlloc, "heapTotal": ms.HeapSys,
			"external": ms.OtherSys, "pid": pid, "uptimeSec": int64(procUp),
		},
		"services": systemServiceStates([]string{"csh-api", "csh-stats", "nginx"}),
		"ports":    ports,
	}
}

func fleetLocalMetrics() map[string]any {
	load1, load5, load15 := procLoadAvg()
	cores := runtime.NumCPU()
	mem := procMemInfo()
	totalMem := mem["MemTotal"]
	availMem := mem["MemAvailable"]
	if availMem == 0 {
		availMem = mem["MemFree"]
	}
	usedMem := uint64(0)
	if totalMem > availMem {
		usedMem = totalMem - availMem
	}
	dTotal, dUsed, _, dPcent := procDiskUsage("/")
	nbRx, nbTx := procNetBytes()
	return map[string]any{
		"load1": load1, "load5": load5, "load15": load15, "cores": cores,
		"memTotal": totalMem, "memUsed": usedMem,
		"diskTotal": dTotal, "diskUsed": dUsed, "diskPct": dPcent,
		"rxTotal": nbRx, "txTotal": nbTx,
		"procRss": procRSSBytes(),
		"uptime":  int64(math.Floor(procUptimeSec())),
		"services": systemServiceStates([]string{"csh-api", "csh-stats", "nginx"}),
		"ok":       true,
	}
}

func fleetSSHMetrics() map[string]any {
	key := "/etc/csh-backend/fleet_key"
	script := strings.Join([]string{
		"cat /proc/loadavg",
		"free -b | sed -n '2p'",
		"df -B1 / | tail -1",
		"cat /proc/net/dev | grep -v lo | tail -1",
		"cat /proc/uptime",
		"systemctl is-active csh-api csh-stats nginx 2>/dev/null | tr '\\n' ' '",
	}, "; echo __F__;")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-i", key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8", "-o", "IdentitiesOnly=yes",
		"root@8.159.148.101", script)
	var outBuf, errBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = "ssh failed"
		}
		if len(msg) > 160 {
			msg = msg[:160]
		}
		return map[string]any{"ok": false, "error": msg}
	}
	parts := strings.Split(outBuf.String(), "__F__")
	get := func(i int) string {
		if i < len(parts) {
			return strings.TrimSpace(parts[i])
		}
		return ""
	}
	ldf := strings.Fields(get(0))
	ld := make([]float64, 3)
	for i := 0; i < 3 && i < len(ldf); i++ {
		ld[i], _ = strconv.ParseFloat(ldf[i], 64)
	}
	memf := strings.Fields(get(1))
	memTotal, memUsed := uint64(0), uint64(0)
	if len(memf) >= 3 {
		mt, _ := strconv.ParseUint(memf[1], 10, 64)
		mu, _ := strconv.ParseUint(memf[2], 10, 64)
		memTotal, memUsed = mt, mu
	}
	dkf := strings.Fields(get(2))
	diskTotal, diskUsed := uint64(0), uint64(0)
	diskPct := ""
	if len(dkf) >= 5 {
		diskTotal, _ = strconv.ParseUint(dkf[1], 10, 64)
		diskUsed, _ = strconv.ParseUint(dkf[2], 10, 64)
		diskPct = dkf[4]
	}
	netf := strings.Fields(get(3))
	rxTotal, txTotal := uint64(0), uint64(0)
	if len(netf) >= 9 {
		rxTotal, _ = strconv.ParseUint(netf[0], 10, 64)
		txTotal, _ = strconv.ParseUint(netf[8], 10, 64)
	}
	upf := strings.Fields(get(4))
	up := 0.0
	if len(upf) > 0 {
		up, _ = strconv.ParseFloat(upf[0], 64)
	}
	svf := strings.Fields(get(5))
	units := []string{"csh-api", "csh-stats", "nginx"}
	services := []any{}
	for i, u := range units {
		state := "unknown"
		if i < len(svf) {
			state = svf[i]
		}
		services = append(services, map[string]any{"name": u, "state": state})
	}
	return map[string]any{
		"ok": true, "load1": ld[0], "load5": ld[1], "load15": ld[2], "cores": runtime.NumCPU(),
		"memTotal": memTotal, "memUsed": memUsed, "diskTotal": diskTotal, "diskUsed": diskUsed,
		"diskPct": diskPct, "rxTotal": rxTotal, "txTotal": txTotal,
		"uptime": int64(math.Floor(up)), "services": services,
	}
}

func fleetHTTPMetrics(host string, port int) map[string]any {
	t0 := time.Now()
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	client := &http.Client{Timeout: 8 * time.Second, Transport: tr}
	req, err := http.NewRequest(http.MethodHead, fmt.Sprintf("https://%s:%d/", host, port), nil)
	if err != nil {
		return map[string]any{"ok": false, "status": nil, "ms": 0}
	}
	req.Header.Set("User-Agent", "csh-fleet-monitor")
	resp, err := client.Do(req)
	if err != nil {
		return map[string]any{"ok": false, "status": nil, "ms": time.Since(t0).Milliseconds()}
	}
	resp.Body.Close()
	return map[string]any{"ok": resp.StatusCode < 500, "status": resp.StatusCode, "ms": time.Since(t0).Milliseconds()}
}

func collectFleetServers() []any {
	var (
		sh, jp map[string]any
		wg     sync.WaitGroup
	)
	wg.Add(2)
	go func() { defer wg.Done(); sh = fleetSSHMetrics() }()
	go func() { defer wg.Done(); jp = fleetHTTPMetrics("209.33.174.187", 443) }()
	local := fleetLocalMetrics()
	wg.Wait()
	return []any{
		map[string]any{"id": "shanghai", "name": "上海 ECS", "ip": "8.159.148.101", "role": "主后端 · csh-api / csh-stats", "kind": "ssh", "metrics": sh},
		map[string]any{"id": "yunyu", "name": "雨云", "ip": "154.9.253.147", "role": "迁移后端 · 本页宿主", "kind": "local", "metrics": local},
		map[string]any{"id": "japan", "name": "日本节点", "ip": "209.33.174.187", "role": "前端 / API 入口", "kind": "http", "metrics": jp},
	}
}

func runtimeMetricFields() map[string]any {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return map[string]any{
		"runtime":          "go",
		"heapAllocMB":      round1(float64(ms.HeapAlloc) / 1048576),
		"heapSysMB":        round1(float64(ms.HeapSys) / 1048576),
		"rssMB":            round1(float64(procRSSBytes()) / 1048576),
		"heapObjects":      ms.HeapObjects,
		"numGoroutine":     runtime.NumGoroutine(),
		"largeBodyGateCap": cap(LargeBodyGate),
		"largeBodyActive":  len(LargeBodyGate),
		"uptimeSec":        int64(time.Since(sysMetricsStart).Seconds()),
	}
}
