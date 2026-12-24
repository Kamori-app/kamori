package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type composeLogging struct {
	Driver  string            `yaml:"driver"`
	Options map[string]string `yaml:"options"`
}

func decodeHostConfiguration(t *testing.T, encoded string) map[string]string {
	t.Helper()
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	gzipReader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	tarReader := tar.NewReader(gzipReader)
	files := make(map[string]string)
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		contents, err := io.ReadAll(tarReader)
		if err != nil {
			t.Fatal(err)
		}
		files[header.Name] = string(contents)
	}
	if err := gzipReader.Close(); err != nil {
		t.Fatal(err)
	}
	return files
}

func TestAutomatedCloudInitIsDeterministicAndBelowProviderLimit(t *testing.T) {
	common := commonHostMaterial{
		hostName:        "kamori-beta-app-1",
		hostPrivateKey:  "HOST PRIVATE KEY",
		hostPublicKey:   "ssh-ed25519 HOST PUBLIC KEY",
		hostCertificate: "HOST CERTIFICATE",
	}
	material := appCloudInitMaterial{
		commonHostMaterial:        common,
		deployPublicKey:           "ssh-ed25519 DEPLOY",
		cloudEnvironment:          "KAMORI_JWT_SECRET=secret\n",
		opaqueServerSetup:         "opaque",
		refreshRotationKey:        "rotation",
		postgresCACertificate:     "CA",
		postgresClientCertificate: "CLIENT CERT",
		postgresClientPrivateKey:  "CLIENT KEY",
	}
	first, err := renderAppCloudInit(material)
	if err != nil {
		t.Fatal(err)
	}
	second, err := renderAppCloudInit(material)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("cloud-init output changed without an input change")
	}
	if len(first) >= cloudInitMaximumBytes {
		t.Fatalf("cloud-init is %d bytes, provider limit is %d", len(first), cloudInitMaximumBytes)
	}
	var parsed map[string]interface{}
	if err := yaml.Unmarshal([]byte(first), &parsed); err != nil {
		t.Fatalf("cloud-init is not valid YAML: %v", err)
	}
	for _, required := range []string{"#cloud-config", "/usr/local/sbin/kamori-first-boot", "gzip+base64", "kamori-beta-app-1"} {
		if !strings.Contains(first, required) {
			t.Fatalf("cloud-init is missing %q", required)
		}
	}
}

func TestRotatableApplicationMaterialLivesOutsideImmutableCloudInit(t *testing.T) {
	t.Parallel()
	material := appCloudInitMaterial{
		commonHostMaterial: commonHostMaterial{
			hostName: "kamori-beta-app-1", hostPrivateKey: "HOST PRIVATE", hostPublicKey: "ssh-ed25519 HOST", hostCertificate: "HOST CERT", configPublicKey: "ssh-ed25519 CONFIG",
		},
		deployPublicKey: "ssh-ed25519 DEPLOY", cloudEnvironment: "KAMORI_JWT_SECRET=runtime-secret\n", opaqueServerSetup: "opaque-secret", refreshRotationKey: "rotation-secret",
		postgresCACertificate: "POSTGRES CA", postgresClientCertificate: "POSTGRES CLIENT", postgresClientPrivateKey: "POSTGRES PRIVATE",
	}
	cloudInit, err := renderAppCloudInit(material)
	if err != nil {
		t.Fatal(err)
	}
	bootstrapFiles := decodeCloudInitFiles(t, cloudInit)
	for _, forbidden := range []string{
		"/etc/kamori/cloud.env",
		"/etc/kamori/secrets/opaque-server-setup",
		"/etc/kamori/postgres-client.key",
		"/etc/ssh/ssh_host_ed25519_key-cert.pub",
	} {
		if _, ok := bootstrapFiles[forbidden]; ok {
			t.Fatalf("rotatable file %s leaked into immutable cloud-init", forbidden)
		}
	}

	configuration, err := renderAppHostConfiguration(material)
	if err != nil {
		t.Fatal(err)
	}
	configurationFiles := decodeHostConfiguration(t, configuration)
	for path, expected := range map[string]string{
		".kamori-role":                                 "app\n",
		"root/etc/kamori/cloud.env":                    "KAMORI_JWT_SECRET=runtime-secret\n",
		"root/etc/kamori/secrets/opaque-server-setup":  "opaque-secret",
		"root/etc/kamori/secrets/refresh-rotation-key": "rotation-secret",
		"root/etc/kamori/postgres-client.key":          "POSTGRES PRIVATE",
		"root/etc/ssh/ssh_host_ed25519_key-cert.pub":   "HOST CERT",
	} {
		if got := configurationFiles[path]; got != expected {
			t.Fatalf("host configuration %s = %q, want %q", path, got, expected)
		}
	}
}

func TestContainerHostsReceiveBoundedLocalStorageConfiguration(t *testing.T) {
	t.Parallel()
	common := commonHostMaterial{hostName: "kamori-beta-test", hostCertificate: "HOST CERT", configPublicKey: "ssh-ed25519 CONFIG"}
	app, err := renderAppHostConfiguration(appCloudInitMaterial{
		commonHostMaterial: common, deployPublicKey: "ssh-ed25519 DEPLOY", cloudEnvironment: "KAMORI_JWT_SECRET=secret\n", opaqueServerSetup: "opaque", refreshRotationKey: "rotation",
		postgresCACertificate: "CA", postgresClientCertificate: "CLIENT CERT", postgresClientPrivateKey: "CLIENT KEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := renderOpsHostConfiguration(opsCloudInitMaterial{
		commonHostMaterial: common, deployPublicKey: "ssh-ed25519 DEPLOY", valkeyPassword: "valkey", grafanaAdminPassword: "grafana", metricsBearerToken: "metrics",
		backupEnvironment: "PRIMARY_S3_KEY_ID=read\n", postgresCACertificate: "CA", postgresJobsCertificate: "JOBS CERT", postgresJobsPrivateKey: "JOBS KEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	database, err := renderDatabaseHostConfiguration(databaseCloudInitMaterial{
		commonHostMaterial: common, postgresEnvironment: "POSTGRES_VERSION=16\n", postgresCACertificate: "CA", postgresServerCertificate: "SERVER CERT", postgresServerPrivateKey: "SERVER KEY",
	})
	if err != nil {
		t.Fatal(err)
	}

	for role, configuration := range map[string]string{"app": app, "ops": ops} {
		files := decodeHostConfiguration(t, configuration)
		for path := range map[string]struct{}{
			"root/etc/docker/daemon.json":                                  {},
			"root/etc/systemd/journald.conf.d/60-kamori-storage.conf":      {},
			"root/usr/local/sbin/kamori-activate-container-storage":        {},
			"root/etc/systemd/system/kamori-container-image-prune.service": {},
			"root/etc/systemd/system/kamori-container-image-prune.timer":   {},
		} {
			if _, ok := files[path]; !ok {
				t.Fatalf("%s host configuration is missing %s", role, path)
			}
		}
	}
	databaseFiles := decodeHostConfiguration(t, database)
	if _, ok := databaseFiles["root/etc/docker/daemon.json"]; ok {
		t.Fatal("database host must not receive Docker storage configuration")
	}

	dockerConfiguration, err := deploymentAsset("host-config/docker-daemon.json")
	if err != nil {
		t.Fatal(err)
	}
	var daemon struct {
		LiveRestore bool              `json:"live-restore"`
		LogDriver   string            `json:"log-driver"`
		LogOptions  map[string]string `json:"log-opts"`
	}
	if err := json.Unmarshal([]byte(dockerConfiguration), &daemon); err != nil {
		t.Fatalf("Docker daemon configuration is invalid JSON: %v", err)
	}
	if !daemon.LiveRestore || daemon.LogDriver != "local" || daemon.LogOptions["max-size"] != "10m" || daemon.LogOptions["max-file"] != "3" {
		t.Fatalf("unexpected Docker storage bounds: %+v", daemon)
	}

	activation, err := deploymentAsset("host-config/kamori-activate-container-storage")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		`dockerd --validate --config-file "$docker_config"`,
		"container-storage-configuration.sha256",
		"journalctl --vacuum-size=512M",
		"systemctl restart docker.service",
		"systemctl enable --now kamori-container-image-prune.timer",
	} {
		if !strings.Contains(activation, required) {
			t.Fatalf("container storage activation is missing %q", required)
		}
	}
	pruneService, err := deploymentAsset("host-config/kamori-container-image-prune.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pruneService, "docker image prune --all --force --filter until=336h") {
		t.Fatal("container image cleanup must remove only unused images older than fourteen days")
	}
	for _, forbidden := range []string{"volume prune", "system prune", "container prune"} {
		if strings.Contains(pruneService, forbidden) {
			t.Fatalf("container cleanup must not execute %q", forbidden)
		}
	}
	installer, err := deploymentAsset("host-config/kamori-install-host-config")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"/usr/local/sbin/kamori-activate-container-storage",
		`if [[ "$installed_configuration_fingerprint" == "$configuration_fingerprint" ]]`,
		"app|ops) /usr/local/sbin/kamori-activate-container-storage",
		"chown 65532:65532 /etc/kamori/secrets/metrics_token",
		"chown 65534:65534 /etc/kamori/secrets/alertmanager-webhook-url",
		"--entrypoint /bin/amtool alertmanager",
		"check-config /etc/alertmanager/alertmanager.yml",
		"up -d --remove-orphans --force-recreate",
	} {
		if !strings.Contains(installer, required) {
			t.Fatalf("host configuration installer is missing %q", required)
		}
	}
}

func TestAlertmanagerWebhookSecretStaysOutsideConfiguration(t *testing.T) {
	t.Parallel()
	configuration, secret, err := renderAlertmanagerConfiguration("https://alerts.example.test/alertmanager?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(configuration, "url_file: /run/secrets/operator_webhook_url") || !strings.Contains(configuration, "send_resolved: true") {
		t.Fatal("Alertmanager webhook configuration does not use its mounted secret file")
	}
	if strings.Contains(configuration, "token=secret") {
		t.Fatal("Alertmanager webhook credential leaked into its readable configuration")
	}
	if secret != "https://alerts.example.test/alertmanager?token=secret\n" {
		t.Fatalf("unexpected Alertmanager secret file: %q", secret)
	}

	disabled, disabledSecret, err := renderAlertmanagerConfiguration("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(disabled, "operator-placeholder") || disabledSecret != "" {
		t.Fatal("missing webhook must retain an explicit no-delivery placeholder")
	}
	for _, invalid := range []string{
		"http://alerts.example.test/hook",
		"/relative/hook",
		"https://alerts.example.test/hook#fragment",
		"https://alerts.example.test/first\nhttps://attacker.example.test/second",
	} {
		if _, _, err := renderAlertmanagerConfiguration(invalid); err == nil {
			t.Fatalf("unsafe Alertmanager webhook URL %q was accepted", invalid)
		}
	}
}

func TestEveryContainerHasBoundedLocalLogs(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		asset    string
		services []string
	}{
		{asset: "cloud-server/compose.yaml", services: []string{"edge", "cloud", "migration", "web", "admin"}},
		{asset: "ops/compose.yaml", services: []string{"valkey", "prometheus", "alertmanager", "grafana"}},
	} {
		contents, err := deploymentAsset(test.asset)
		if err != nil {
			t.Fatal(err)
		}
		var compose struct {
			Services map[string]struct {
				Logging composeLogging `yaml:"logging"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(contents), &compose); err != nil {
			t.Fatalf("parse %s: %v", test.asset, err)
		}
		for _, service := range test.services {
			logging := compose.Services[service].Logging
			if logging.Driver != "local" || logging.Options["max-size"] != "10m" || logging.Options["max-file"] != "3" {
				t.Errorf("%s service %s has unbounded logging: %+v", test.asset, service, logging)
			}
		}
	}
}

func TestCloudAndEdgeHaveAStopGracePeriod(t *testing.T) {
	t.Parallel()
	contents, err := deploymentAsset("cloud-server/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			StopGracePeriod string `yaml:"stop_grace_period"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(contents), &compose); err != nil {
		t.Fatal(err)
	}
	// The cloud server drains for 20 seconds by default; the stop must
	// outlast that, or the container is killed with requests in flight.
	for _, service := range []string{"cloud", "edge"} {
		if got := compose.Services[service].StopGracePeriod; got != "30s" {
			t.Errorf("service %s stop_grace_period = %q, want 30s", service, got)
		}
	}
}

// caddyBlock returns the lines of the first block opened by a line equal to
// `opener {` after the start of contents, without the nested blocks' braces.
func caddyBlock(t *testing.T, contents, opener string) []string {
	t.Helper()
	lines := strings.Split(contents, "\n")
	for index, line := range lines {
		if strings.TrimSpace(line) != opener+" {" {
			continue
		}
		depth := 1
		var block []string
		for _, inner := range lines[index+1:] {
			trimmed := strings.TrimSpace(inner)
			if strings.HasSuffix(trimmed, "{") {
				depth++
			}
			if trimmed == "}" {
				depth--
				if depth == 0 {
					return block
				}
			}
			block = append(block, trimmed)
		}
		t.Fatalf("block %q is not closed", opener)
	}
	t.Fatalf("Caddyfile has no %q block", opener)
	return nil
}

func TestCaddyTimeoutsCoverTheLongestBodyDeadline(t *testing.T) {
	t.Parallel()
	caddyfile, err := deploymentAsset("edge/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	servers := caddyBlock(t, caddyfile, "servers")
	timeouts := caddyBlock(t, strings.Join(servers, "\n"), "timeouts")
	values := make(map[string]time.Duration)
	for _, line := range timeouts {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("unexpected timeouts line %q", line)
		}
		value, err := time.ParseDuration(fields[1])
		if err != nil {
			t.Fatalf("timeout %s: %v", fields[0], err)
		}
		values[fields[0]] = value
	}
	// The cloud server reads a large body for at most 660 s
	// (KAMORI_MAX_BODY_TIMEOUT_SECONDS); Caddy must not cut it earlier.
	if got := values["read_body"]; got < 660*time.Second {
		t.Errorf("read_body = %v, want at least 660s", got)
	}
	if got := values["read_header"]; got != 10*time.Second {
		t.Errorf("read_header = %v, want 10s", got)
	}
	if got := values["idle"]; got != 2*time.Minute {
		t.Errorf("idle = %v, want 2m", got)
	}
	if _, ok := values["write"]; ok {
		t.Error("write must stay unset: a slow download is bounded by the server")
	}
}

func TestCaddyHidesMetricsFromTheAPIHost(t *testing.T) {
	t.Parallel()
	caddyfile, err := deploymentAsset("edge/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	// The public API host answers 404 for /metrics before it proxies anything;
	// only the bearer token would protect it otherwise.
	api := caddyBlock(t, caddyfile, "handle @api")
	metrics, proxy := -1, -1
	for index, line := range api {
		switch line {
		case "respond /metrics 404":
			metrics = index
		case "reverse_proxy cloud:8080":
			proxy = index
		}
	}
	if metrics < 0 {
		t.Fatalf("handle @api must answer 404 for /metrics: %q", api)
	}
	if proxy < 0 || proxy < metrics {
		t.Fatalf("handle @api must still proxy the API after the /metrics refusal: %q", api)
	}
	// Prometheus scrapes over the private network without the API host name,
	// and only its own address may: a public request with another Host
	// reaches the same listener through the load balancer (10.42.0.5).
	if strings.Contains(caddyfile, "handle /metrics {") {
		t.Fatal("a /metrics handler without a peer gate serves any Host from the internet")
	}
	matcher := caddyBlock(t, caddyfile, "@prometheus")
	want := []string{"path /metrics", "remote_ip " + valkeyPrivateIP + "/32"}
	if strings.Join(matcher, "\n") != strings.Join(want, "\n") {
		t.Fatalf("@prometheus must match /metrics from the ops host %s only: %q", valkeyPrivateIP, matcher)
	}
	scrape := caddyBlock(t, caddyfile, "handle @prometheus")
	if len(scrape) != 1 || scrape[0] != "reverse_proxy cloud:8080" {
		t.Fatalf("handle @prometheus must proxy to the cloud server: %q", scrape)
	}
	// Everything else falls through to the site's final 404.
	site := caddyBlock(t, caddyfile, ":8080")
	if site[len(site)-1] != "respond 404" {
		t.Fatalf("the site must end with respond 404: %q", site[len(site)-3:])
	}
}

// composeBytes parses a Compose byte value such as 512m or 1g (binary units).
func composeBytes(t *testing.T, value string) int64 {
	t.Helper()
	units := map[byte]int64{'b': 1, 'k': 1 << 10, 'm': 1 << 20, 'g': 1 << 30}
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return 0
	}
	multiplier, ok := units[value[len(value)-1]]
	number := value
	if ok {
		number = value[:len(value)-1]
	} else {
		multiplier = 1
	}
	parsed, err := strconv.ParseInt(number, 10, 64)
	if err != nil {
		t.Fatalf("invalid byte value %q: %v", value, err)
	}
	return parsed * multiplier
}

func TestCloudHasAMemoryLimit(t *testing.T) {
	t.Parallel()
	contents, err := deploymentAsset("cloud-server/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			MemLimit string `yaml:"mem_limit"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(contents), &compose); err != nil {
		t.Fatal(err)
	}
	limit := composeBytes(t, compose.Services["cloud"].MemLimit)
	// Twice the worst peak RSS of the rotation at the limits (task 8a,
	// 194.1 MiB), rounded up to 256 MiB, or the provisional 1 GiB.
	if limit != 1<<30 {
		t.Errorf("cloud mem_limit = %d bytes, want 1g", limit)
	}
	if got := compose.Services["migration"].MemLimit; got != "" {
		t.Errorf("migration must not inherit the server's memory limit: %q", got)
	}
}

func TestHostDiskAlertsHaveEarlyAndCriticalThresholds(t *testing.T) {
	t.Parallel()
	alerts, err := deploymentAsset("ops/alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"alert: KamoriHostDiskSpaceWarning",
		`> 0.70`,
		"severity: warning",
		"alert: KamoriHostDiskSpaceCritical",
		`> 0.85`,
		"severity: critical",
	} {
		if !strings.Contains(alerts, required) {
			t.Fatalf("host disk alert rules are missing %q", required)
		}
	}
}

func TestValkeyAlertExists(t *testing.T) {
	t.Parallel()
	alerts, err := deploymentAsset("ops/alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"alert: KamoriValkeyUnavailable",
		"expr: max(kamori_valkey_up) == 0",
		"for: 2m",
	} {
		if !strings.Contains(alerts, required) {
			t.Fatalf("Valkey alert rule is missing %q", required)
		}
	}
	rule := alerts[strings.Index(alerts, "alert: KamoriValkeyUnavailable"):]
	if end := strings.Index(rule, "\n\n"); end >= 0 {
		rule = rule[:end]
	}
	if !strings.Contains(rule, "severity: critical") {
		t.Fatalf("Valkey alert is not critical:\n%s", rule)
	}
}

func TestPrometheusRetentionIsBoundedByTimeAndDisk(t *testing.T) {
	t.Parallel()
	compose, err := deploymentAsset("ops/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"--storage.tsdb.retention.time=30d",
		"--storage.tsdb.retention.size=5GB",
	} {
		if !strings.Contains(compose, required) {
			t.Fatalf("Prometheus retention is missing %q", required)
		}
	}
}

func TestEveryRoleCloudInitIsValidAndBelowProviderLimit(t *testing.T) {
	common := commonHostMaterial{hostName: "kamori-beta-test", hostPrivateKey: "HOST KEY", hostPublicKey: "ssh-ed25519 HOST PUBLIC KEY", hostCertificate: "HOST CERT"}
	documents := map[string]struct {
		value string
		err   error
	}{
		"ops": func() struct {
			value string
			err   error
		} {
			value, err := renderOpsCloudInit(opsCloudInitMaterial{
				commonHostMaterial: common, deployPublicKey: "ssh-ed25519 DEPLOY", valkeyPassword: "valkey", grafanaAdminPassword: "grafana", metricsBearerToken: "metrics",
				backupEnvironment: "PRIMARY_S3_KEY_ID=read\n", postgresCACertificate: "CA", postgresJobsCertificate: "JOBS CERT", postgresJobsPrivateKey: "JOBS KEY",
			})
			return struct {
				value string
				err   error
			}{value, err}
		}(),
		"database": func() struct {
			value string
			err   error
		} {
			value, err := renderDatabaseCloudInit(databaseCloudInitMaterial{
				commonHostMaterial: common, volumeID: "123", postgresEnvironment: "POSTGRES_VERSION=16\n", postgresCACertificate: "CA", postgresServerCertificate: "SERVER CERT", postgresServerPrivateKey: "SERVER KEY",
			})
			return struct {
				value string
				err   error
			}{value, err}
		}(),
	}
	for role, document := range documents {
		if document.err != nil {
			t.Fatalf("render %s cloud-init: %v", role, document.err)
		}
		if len(document.value) >= cloudInitMaximumBytes {
			t.Fatalf("%s cloud-init is %d bytes, provider limit is %d", role, len(document.value), cloudInitMaximumBytes)
		}
		var parsed map[string]interface{}
		if err := yaml.Unmarshal([]byte(document.value), &parsed); err != nil {
			t.Fatalf("%s cloud-init is not valid YAML: %v", role, err)
		}
	}
}

func TestPrivateHostEgressConfiguresProviderDNSBeforePackageInstallation(t *testing.T) {
	t.Parallel()

	script := commonFirstBoot("curl", true)
	routeSetup := strings.Index(script, "/usr/local/sbin/kamori-private-default-route")
	packageInstall := strings.Index(script, "for attempt in $(seq 1 120); do")
	if routeSetup < 0 {
		t.Fatal("private first-boot script does not configure egress before package installation")
	}
	if packageInstall < 0 || routeSetup >= packageInstall {
		t.Fatal("private egress must be configured before package installation")
	}

	document, err := renderCloudInit("app", commonHostMaterial{
		hostName:        "kamori-beta-app-1",
		hostPrivateKey:  "HOST KEY",
		hostPublicKey:   "ssh-ed25519 HOST PUBLIC KEY",
		hostCertificate: "HOST CERT",
	}, nil, script)
	if err != nil {
		t.Fatal(err)
	}

	files := decodeCloudInitFiles(t, document)
	routeScript, ok := files["/usr/local/sbin/kamori-private-default-route"]
	if !ok {
		t.Fatal("private cloud-init is missing its egress setup script")
	}
	for _, command := range []string{
		`ip route replace default via 10.42.0.1 dev "$private_interface" onlink`,
		`resolvectl dns "$private_interface" 185.12.64.1 185.12.64.2`,
		`resolvectl domain "$private_interface" '~.'`,
		`resolvectl default-route "$private_interface" yes`,
	} {
		if !strings.Contains(routeScript, command) {
			t.Fatalf("private egress setup is missing %q", command)
		}
	}
	for path, required := range map[string]string{
		"/etc/netplan/60-kamori-private-egress.yaml":        "via: 10.42.0.1",
		"/etc/systemd/system/kamori-private-egress.service": "ExecStart=/usr/local/sbin/kamori-private-default-route",
		"/etc/systemd/system/kamori-private-egress.timer":   "OnUnitActiveSec=1min",
	} {
		if !strings.Contains(files[path], required) {
			t.Fatalf("private cloud-init file %s is missing %q", path, required)
		}
	}
	if !strings.Contains(script, "systemctl enable --now kamori-private-egress.timer") {
		t.Fatal("private first-boot script does not enable continuous egress reconciliation")
	}
}

func TestPrivateHostConfigurationPersistsAndReappliesEgress(t *testing.T) {
	t.Parallel()

	material := appCloudInitMaterial{
		commonHostMaterial: commonHostMaterial{
			hostName: "kamori-beta-app-1", hostCertificate: "HOST CERT", configPublicKey: "ssh-ed25519 CONFIG",
		},
		deployPublicKey: "ssh-ed25519 DEPLOY", cloudEnvironment: "KAMORI_JWT_SECRET=secret\n", opaqueServerSetup: "opaque", refreshRotationKey: "rotation",
		postgresCACertificate: "CA", postgresClientCertificate: "CLIENT CERT", postgresClientPrivateKey: "CLIENT KEY",
	}
	configuration, err := renderAppHostConfiguration(material)
	if err != nil {
		t.Fatal(err)
	}
	files := decodeHostConfiguration(t, configuration)
	resolver := files["root/etc/systemd/resolved.conf.d/60-kamori-private-egress.conf"]
	if resolver != "[Resolve]\nDNS=185.12.64.1 185.12.64.2\n" {
		t.Fatalf("private resolver configuration = %q", resolver)
	}
	if _, ok := files["root/usr/local/sbin/kamori-repair-egress"]; !ok {
		t.Fatal("host configuration is missing the restricted egress repair entrypoint")
	}
	for path, required := range map[string]string{
		"root/etc/netplan/60-kamori-private-egress.yaml":        "via: 10.42.0.1",
		"root/etc/systemd/system/kamori-private-egress.service": "ExecStart=/usr/local/sbin/kamori-private-default-route",
		"root/etc/systemd/system/kamori-private-egress.timer":   "OnUnitActiveSec=1min",
		"root/usr/local/sbin/kamori-private-default-route":      "ip route replace default via 10.42.0.1",
	} {
		if !strings.Contains(files[path], required) {
			t.Fatalf("private host configuration file %s is missing %q", path, required)
		}
	}
	if _, ok := files["root/usr/local/sbin/kamori-install-host-config"]; !ok {
		t.Fatal("host configuration is missing the atomic configuration installer")
	}
	if _, ok := files["root/usr/local/sbin/kamori-apply-host-config"]; ok {
		t.Fatal("host configuration must not overwrite the legacy running installer")
	}
	for _, required := range []string{
		"/usr/local/sbin/kamori-install-host-config app",
		"/usr/local/sbin/kamori-repair-egress app",
	} {
		if !strings.Contains(files["root/etc/sudoers.d/kamori-configure"], required) {
			t.Fatalf("configuration sudoers is missing exact command %q", required)
		}
	}

	installScript, err := deploymentAsset("host-config/kamori-install-host-config")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"/usr/local/sbin/kamori-repair-egress app",
		"/usr/local/sbin/kamori-repair-egress ops",
		"/usr/local/sbin/kamori-repair-egress db-primary",
		"chown deploy:deploy \\",
		"/home/deploy/.ssh/authorized_keys",
		"chmod 0755 /home/deploy",
		"chmod 0700 /home/deploy/.ssh",
		"chmod 0600 /home/deploy/.ssh/authorized_keys",
	} {
		if !strings.Contains(installScript, required) {
			t.Fatalf("host configuration does not delegate to %q", required)
		}
	}

	repairScript, err := deploymentAsset("host-config/kamori-repair-egress")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"netplan generate",
		"networkctl reload",
		"systemctl enable --now kamori-private-egress.timer",
		"systemctl restart systemd-resolved.service",
		"systemctl restart kamori-private-egress.service",
		"systemctl restart kamori-nat-gateway.service",
		"resolvectl flush-caches",
	} {
		if !strings.Contains(repairScript, required) {
			t.Fatalf("egress repair is missing recovery command %q", required)
		}
	}
	for _, forbidden := range []string{
		"docker compose",
		"bootstrap-primary",
		"pgbackrest",
		"curl ",
		"/health",
		"resolvectl query",
	} {
		if strings.Contains(repairScript, forbidden) {
			t.Fatalf("restricted egress repair must not contain %q", forbidden)
		}
	}
}

func TestPostgresVolumeIsExpandedBeforeDatabaseActivation(t *testing.T) {
	t.Parallel()

	bootstrap, err := deploymentAsset("postgres/bootstrap-primary")
	if err != nil {
		t.Fatal(err)
	}
	postgresLibrary, err := deploymentAsset("postgres/postgres-lib")
	if err != nil {
		t.Fatal(err)
	}

	resize := strings.Index(bootstrap, "resize_postgres_volume_filesystem")
	start := strings.Index(bootstrap, "systemctl enable --now postgresql.service")
	if resize < 0 || start < 0 || resize >= start {
		t.Fatal("PostgreSQL bootstrap must expand the dedicated filesystem before starting PostgreSQL")
	}
	for _, required := range []string{
		`mountpoint -q "$volume_mount"`,
		`mounted_target=$(findmnt --noheadings --output TARGET --target "$POSTGRES_DATA_DIR")`,
		`if [[ "$mounted_target" != "$volume_mount" ]]`,
		`if [[ ! -b "$mounted_source" ]]`,
		`if [[ "$filesystem_type" != ext4 ]]`,
		`resize2fs "$mounted_source"`,
		"archive_timeout = '5min'",
	} {
		if !strings.Contains(postgresLibrary, required) {
			t.Fatalf("PostgreSQL volume/WAL guardrail is missing %q", required)
		}
	}
	if strings.Contains(postgresLibrary, "archive_timeout = '60s'") {
		t.Fatal("one-minute forced WAL rotation would exhaust the beta volume too quickly during an archive outage")
	}
}

func TestConfigurationDispatchAllowsOnlyExactReviewedCommands(t *testing.T) {
	t.Parallel()

	dispatch, err := deploymentAsset("host-config/kamori-config-dispatch")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		`"apply ${role}")`,
		`"repair-egress ${role}")`,
		`exec sudo /usr/local/sbin/kamori-install-host-config "$role"`,
		`exec sudo /usr/local/sbin/kamori-repair-egress "$role"`,
	} {
		if !strings.Contains(dispatch, required) {
			t.Fatalf("configuration dispatch is missing %q", required)
		}
	}
}

func TestUnchangedHostConfigurationSkipsRoleActivation(t *testing.T) {
	t.Parallel()

	installer, err := deploymentAsset("host-config/kamori-install-host-config")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		`configuration_marker="/var/lib/kamori/host-configuration-${role}.sha256"`,
		`configuration_fingerprint=$(sha256sum "$archive"`,
		`if [[ "$installed_configuration_fingerprint" == "$configuration_fingerprint" ]]`,
		`mv "$marker_temporary" "$configuration_marker"`,
	} {
		if !strings.Contains(installer, required) {
			t.Fatalf("host configuration installer is missing %q", required)
		}
	}
	skip := strings.Index(installer, `if [[ "$installed_configuration_fingerprint" == "$configuration_fingerprint" ]]`)
	installFiles := strings.Index(installer, `while IFS= read -r -d '' source; do`)
	writeMarker := strings.Index(installer, `mv "$marker_temporary" "$configuration_marker"`)
	if skip < 0 || installFiles < 0 || writeMarker < 0 || skip >= installFiles || installFiles >= writeMarker {
		t.Fatal("configuration must skip before activation and record its fingerprint only after activation")
	}

	const repairCall = "\nrestore_deploy_ssh_permissions\n"
	if count := strings.Count(installer, repairCall); count != 2 {
		t.Fatalf("deploy SSH permissions are repaired %d times, want before no-op and after file install", count)
	}
	firstRepair := strings.Index(installer, repairCall)
	lastRepair := strings.LastIndex(installer, repairCall)
	if firstRepair >= skip || lastRepair <= installFiles {
		t.Fatal("deploy SSH permissions must be repaired before the no-op check and after file installation")
	}
}

func TestUnrelatedHostConfigurationDoesNotRestartPostgres(t *testing.T) {
	t.Parallel()
	installer, err := deploymentAsset("host-config/kamori-install-host-config")
	if err != nil {
		t.Fatal(err)
	}
	comparison := strings.Index(installer, `database_activation_required=0`)
	installation := strings.Index(installer, `while IFS= read -r -d '' source; do`)
	activation := strings.Index(installer, `if [[ "$database_activation_required" == 1 ]]`)
	if comparison < 0 || installation < 0 || activation < 0 || comparison >= installation || installation >= activation {
		t.Fatal("database activation inputs must be compared before installation and checked before bootstrap")
	}
	for _, required := range []string{
		"etc/kamori/postgres.env",
		"etc/kamori/tls/postgres.key",
		"usr/local/lib/kamori/postgres-lib",
		"usr/local/lib/kamori/bootstrap-primary",
		`cmp --silent "$work_dir/root/$relative_path" "/$relative_path"`,
		"PostgreSQL activation inputs are unchanged; skipping database restart",
	} {
		if !strings.Contains(installer, required) {
			t.Fatalf("database activation guard is missing %q", required)
		}
	}
}

func TestHostConfigurationFilesAreInstalledAtomically(t *testing.T) {
	t.Parallel()

	installer, err := deploymentAsset("host-config/kamori-install-host-config")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		`install_temporary=$(mktemp "$destination_directory/.kamori-host-config.XXXXXX")`,
		`chmod --reference="$source" "$install_temporary"`,
		`mv -fT "$install_temporary" "$destination"`,
		"rm -f /usr/local/sbin/kamori-apply-host-config",
	} {
		if !strings.Contains(installer, required) {
			t.Fatalf("atomic host configuration installer is missing %q", required)
		}
	}
	if strings.Contains(installer, `cp -a "$work_dir/root/." /`) {
		t.Fatal("host configuration must not overwrite a running shell script in place")
	}
}

func TestPostgresRepositoryCheckRunsOnlyForChangedBackupConfiguration(t *testing.T) {
	t.Parallel()

	bootstrap, err := deploymentAsset("postgres/bootstrap-primary")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"backup_config_marker=/var/lib/kamori/pgbackrest-configuration.sha256",
		"backup_config_fingerprint=$(sha256sum /etc/pgbackrest/pgbackrest.conf",
		`if [[ "$installed_backup_config_fingerprint" != "$backup_config_fingerprint" ]]`,
		`mv "$temporary_marker" "$backup_config_marker"`,
	} {
		if !strings.Contains(bootstrap, required) {
			t.Fatalf("PostgreSQL bootstrap is missing %q", required)
		}
	}
	if count := strings.Count(bootstrap, "pgbackrest --stanza=kamori check"); count != 1 {
		t.Fatalf("PostgreSQL bootstrap contains %d repository checks, want one guarded check", count)
	}
}

func TestRegistryOperationsHaveBoundedRetries(t *testing.T) {
	t.Parallel()

	login, err := deploymentAsset("cloud-server/kamori-registry-login")
	if err != nil {
		t.Fatal(err)
	}
	deploy, err := deploymentAsset("cloud-server/deploy-cloud-server")
	if err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{"login": login, "deploy": deploy} {
		if !strings.Contains(script, "for attempt in $(seq 1 5); do") {
			t.Fatalf("%s script is missing its bounded registry retry", name)
		}
		if !strings.Contains(script, `if [[ "$attempt" == 5 ]]`) {
			t.Fatalf("%s script does not stop after the bounded retry count", name)
		}
	}
}

func TestContainerHostsDisableCloudInitNetworkHotplug(t *testing.T) {
	t.Parallel()

	common := commonHostMaterial{hostName: "kamori-beta-test", hostPrivateKey: "HOST KEY", hostPublicKey: "ssh-ed25519 HOST PUBLIC KEY", hostCertificate: "HOST CERT"}
	app, err := renderAppCloudInit(appCloudInitMaterial{
		commonHostMaterial: common, deployPublicKey: "ssh-ed25519 DEPLOY", cloudEnvironment: "KAMORI_JWT_SECRET=secret\n", opaqueServerSetup: "opaque", refreshRotationKey: "rotation",
		postgresCACertificate: "CA", postgresClientCertificate: "CLIENT CERT", postgresClientPrivateKey: "CLIENT KEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := renderOpsCloudInit(opsCloudInitMaterial{
		commonHostMaterial: common, deployPublicKey: "ssh-ed25519 DEPLOY", valkeyPassword: "valkey", grafanaAdminPassword: "grafana", metricsBearerToken: "metrics",
		backupEnvironment: "PRIMARY_S3_KEY_ID=read\n", postgresCACertificate: "CA", postgresJobsCertificate: "JOBS CERT", postgresJobsPrivateKey: "JOBS KEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	database, err := renderDatabaseCloudInit(databaseCloudInitMaterial{
		commonHostMaterial: common, volumeID: "123", postgresEnvironment: "POSTGRES_VERSION=16\n", postgresCACertificate: "CA", postgresServerCertificate: "SERVER CERT", postgresServerPrivateKey: "SERVER KEY",
	})
	if err != nil {
		t.Fatal(err)
	}

	const maskCommand = "systemctl mask cloud-init-hotplugd.socket cloud-init-hotplugd.service"
	const idempotentReset = "systemctl reset-failed cloud-init-hotplugd.service || true"
	for role, document := range map[string]string{"app": app, "ops": ops} {
		firstBoot := decodeCloudInitFiles(t, document)["/usr/local/sbin/kamori-first-boot"]
		if !strings.Contains(firstBoot, maskCommand) {
			t.Fatalf("%s container host does not disable cloud-init network hotplug", role)
		}
		if !strings.Contains(firstBoot, idempotentReset) {
			t.Fatalf("%s container host does not reset a missing hotplug failure idempotently", role)
		}
	}
	databaseFirstBoot := decodeCloudInitFiles(t, database)["/usr/local/sbin/kamori-first-boot"]
	if strings.Contains(databaseFirstBoot, maskCommand) {
		t.Fatal("database host must retain cloud-init network hotplug support")
	}
}

func TestMigrationUsesTheServiceComposeEnvironment(t *testing.T) {
	t.Parallel()

	script, err := deploymentAsset("cloud-server/deploy-cloud-server")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "/usr/bin/docker run --rm") {
		t.Fatal("migration must not use docker run because its env-file parser differs from Compose")
	}
	for _, required := range []string{
		"--file /opt/kamori/release/compose.yaml",
		`--env-file "$temporary_release"`,
		"run --rm --no-deps migration migrate",
	} {
		if !strings.Contains(script, required) {
			t.Fatalf("migration command is missing %q", required)
		}
	}
	release := strings.Index(script, "temporary_release=$(mktemp")
	migration := strings.Index(script, "run --rm --no-deps migration migrate")
	if release < 0 || migration < 0 || release >= migration {
		t.Fatal("immutable release environment must be rendered before the migration starts")
	}
}

func TestMigrationServiceDoesNotClaimTheRuntimeAddress(t *testing.T) {
	t.Parallel()

	compose, err := deploymentAsset("cloud-server/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	migrationStart := strings.Index(compose, "\n  migration:\n")
	webStart := strings.Index(compose, "\n  web:\n")
	if migrationStart < 0 || webStart <= migrationStart {
		t.Fatal("compose file is missing the isolated migration service")
	}
	migration := compose[migrationStart:webStart]
	for _, required := range []string{"profiles:", "- migration", "- kamori_internal"} {
		if !strings.Contains(migration, required) {
			t.Fatalf("migration service is missing %q", required)
		}
	}
	if strings.Contains(migration, "ipv4_address:") || strings.Contains(migration, "ports:") {
		t.Fatal("migration service must use a dynamic private address and expose no host ports")
	}
	var parsed struct {
		Services map[string]struct {
			Image       string   `yaml:"image"`
			Environment []string `yaml:"env_file"`
			Volumes     []string `yaml:"volumes"`
			ReadOnly    bool     `yaml:"read_only"`
			Profiles    []string `yaml:"profiles"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(compose), &parsed); err != nil {
		t.Fatalf("cloud compose is not valid YAML: %v", err)
	}
	cloud, cloudExists := parsed.Services["cloud"]
	migrationService, migrationExists := parsed.Services["migration"]
	if !cloudExists || !migrationExists {
		t.Fatal("cloud compose must define runtime and migration services")
	}
	if migrationService.Image != cloud.Image || len(migrationService.Environment) == 0 ||
		len(migrationService.Volumes) != len(cloud.Volumes) || !migrationService.ReadOnly {
		t.Fatal("migration service must inherit the cloud image, environment, secrets, and hardening")
	}
	if len(migrationService.Profiles) != 1 || migrationService.Profiles[0] != "migration" {
		t.Fatal("migration service must remain excluded from the normal runtime profile")
	}
}

func decodeCloudInitFiles(t *testing.T, document string) map[string]string {
	t.Helper()

	var parsed struct {
		WriteFiles []struct {
			Path     string `yaml:"path"`
			Encoding string `yaml:"encoding"`
			Content  string `yaml:"content"`
		} `yaml:"write_files"`
	}
	if err := yaml.Unmarshal([]byte(document), &parsed); err != nil {
		t.Fatalf("cloud-init is not valid YAML: %v", err)
	}

	files := make(map[string]string, len(parsed.WriteFiles))
	for _, file := range parsed.WriteFiles {
		if file.Encoding != "gzip+base64" {
			t.Fatalf("%s uses unexpected encoding %q", file.Path, file.Encoding)
		}
		compressed, err := base64.StdEncoding.DecodeString(file.Content)
		if err != nil {
			t.Fatalf("decode %s: %v", file.Path, err)
		}
		reader, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			t.Fatalf("decompress %s: %v", file.Path, err)
		}
		contents, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("read %s: %v", file.Path, err)
		}
		if err := reader.Close(); err != nil {
			t.Fatalf("close %s reader: %v", file.Path, err)
		}
		files[file.Path] = string(contents)
	}
	return files
}

func TestFirstBootPinsSSHSocketBeforePackageInstallation(t *testing.T) {
	t.Parallel()

	script := commonFirstBoot("curl", false)
	commands := []string{
		"install -d -o root -g root -m 0700 /var/lib/kamori/bootstrap",
		"install -o root -g root -m 0600 /var/lib/kamori/bootstrap/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key",
		"install -o root -g root -m 0644 /var/lib/kamori/bootstrap/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ed25519_key.pub",
		"install -o deploy -g deploy -m 0600 /etc/kamori/config-authorized-key /home/deploy/.ssh/authorized_keys",
		"install -d -o root -g root -m 0755 /run/sshd",
		"sshd -t",
		"systemctl stop ssh.service",
		"systemctl daemon-reload",
		"systemctl enable ssh.socket",
		"systemctl restart ssh.socket",
	}
	previous := -1
	for _, command := range commands {
		position := strings.Index(script, command)
		if position < 0 {
			t.Fatalf("first-boot script is missing %q", command)
		}
		if position <= previous {
			t.Fatalf("first-boot SSH transition is out of order at %q", command)
		}
		previous = position
	}

	packageInstall := strings.Index(script, "for attempt in $(seq 1 120); do")
	if packageInstall < 0 {
		t.Fatal("first-boot script is missing the package installation loop")
	}
	if previous >= packageInstall {
		t.Fatal("SSH must move to its configured port before package installation")
	}
	for _, forbidden := range []string{
		"systemctl disable --now ssh.socket",
		"systemctl enable ssh.service",
		"systemctl restart ssh.service",
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("first-boot script must not switch away from socket activation: found %q", forbidden)
		}
	}
}

func TestRenderedCloudInitReplacesDefaultSSHSocketListener(t *testing.T) {
	t.Parallel()

	document, err := renderCloudInit("test", commonHostMaterial{
		hostName:        "kamori-beta-test",
		hostPrivateKey:  "HOST KEY",
		hostPublicKey:   "ssh-ed25519 HOST PUBLIC KEY",
		hostCertificate: "HOST CERT",
	}, nil, commonFirstBoot("curl", false))
	if err != nil {
		t.Fatal(err)
	}

	var parsed struct {
		WriteFiles []struct {
			Path     string `yaml:"path"`
			Encoding string `yaml:"encoding"`
			Content  string `yaml:"content"`
		} `yaml:"write_files"`
	}
	if err := yaml.Unmarshal([]byte(document), &parsed); err != nil {
		t.Fatalf("cloud-init is not valid YAML: %v", err)
	}

	const socketDropIn = "/etc/systemd/system/ssh.socket.d/60-kamori-listen.conf"
	for _, file := range parsed.WriteFiles {
		if file.Path != socketDropIn {
			continue
		}
		if file.Encoding != "gzip+base64" {
			t.Fatalf("SSH socket drop-in uses unexpected encoding %q", file.Encoding)
		}
		compressed, err := base64.StdEncoding.DecodeString(file.Content)
		if err != nil {
			t.Fatalf("decode SSH socket drop-in: %v", err)
		}
		reader, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			t.Fatalf("decompress SSH socket drop-in: %v", err)
		}
		contents, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("read SSH socket drop-in: %v", err)
		}
		if err := reader.Close(); err != nil {
			t.Fatalf("close SSH socket drop-in reader: %v", err)
		}
		if got, want := string(contents), "[Socket]\nListenStream=\nListenStream=2022\n"; got != want {
			t.Fatalf("SSH socket drop-in = %q, want %q", got, want)
		}
		return
	}
	t.Fatalf("cloud-init is missing %s", socketDropIn)
}

func TestRenderedCloudInitStagesRawSSHHostIdentityOutsideEtcSSH(t *testing.T) {
	t.Parallel()

	document, err := renderCloudInit("test", commonHostMaterial{
		hostName:        "kamori-beta-test",
		hostPrivateKey:  "HOST PRIVATE KEY",
		hostPublicKey:   "ssh-ed25519 HOST PUBLIC KEY",
		hostCertificate: "HOST CERTIFICATE",
	}, nil, commonFirstBoot("curl", false))
	if err != nil {
		t.Fatal(err)
	}

	var parsed struct {
		WriteFiles []struct {
			Path        string `yaml:"path"`
			Permissions string `yaml:"permissions"`
			Encoding    string `yaml:"encoding"`
			Content     string `yaml:"content"`
		} `yaml:"write_files"`
	}
	if err := yaml.Unmarshal([]byte(document), &parsed); err != nil {
		t.Fatalf("cloud-init is not valid YAML: %v", err)
	}

	expected := map[string]struct {
		permissions string
		content     string
	}{
		"/var/lib/kamori/bootstrap/ssh_host_ed25519_key":     {permissions: "0600", content: "HOST PRIVATE KEY"},
		"/var/lib/kamori/bootstrap/ssh_host_ed25519_key.pub": {permissions: "0644", content: "ssh-ed25519 HOST PUBLIC KEY"},
	}

	for _, file := range parsed.WriteFiles {
		if strings.HasPrefix(file.Path, "/etc/ssh/ssh_host_") {
			t.Fatalf("host identity must not be written before cloud-init cc_ssh: %s", file.Path)
		}
		want, ok := expected[file.Path]
		if !ok {
			continue
		}
		if file.Permissions != want.permissions {
			t.Fatalf("%s permissions = %q, want %q", file.Path, file.Permissions, want.permissions)
		}
		if file.Encoding != "gzip+base64" {
			t.Fatalf("%s uses unexpected encoding %q", file.Path, file.Encoding)
		}
		compressed, err := base64.StdEncoding.DecodeString(file.Content)
		if err != nil {
			t.Fatalf("decode %s: %v", file.Path, err)
		}
		reader, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			t.Fatalf("decompress %s: %v", file.Path, err)
		}
		contents, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("read %s: %v", file.Path, err)
		}
		if err := reader.Close(); err != nil {
			t.Fatalf("close %s reader: %v", file.Path, err)
		}
		if got := string(contents); got != want.content {
			t.Fatalf("%s content = %q, want %q", file.Path, got, want.content)
		}
		delete(expected, file.Path)
	}
	if len(expected) != 0 {
		for path := range expected {
			t.Errorf("cloud-init is missing %s", path)
		}
	}
}

func TestRenderedHostEnvironmentsKeepExternalCredentialsScoped(t *testing.T) {
	postgres := renderPostgresEnvironment("app", "jobs", "postgres-key", "postgres-secret", "cipher")
	for _, expected := range []string{
		"PGBACKREST_S3_BUCKET=kamori-production-postgres",
		`PGBACKREST_S3_KEY_ID='postgres-key'`,
		"POSTGRES_DATA_DIR=/srv/kamori-postgres/postgresql/16/main",
	} {
		if !strings.Contains(postgres, expected) {
			t.Fatalf("PostgreSQL environment is missing %q", expected)
		}
	}

	backup := renderBackupEnvironment("read-key", "read-secret", "dr-key", "dr-secret", "jobs", "kamori-production-dr")
	for _, expected := range []string{
		"PRIMARY_S3_BUCKET=kamori-production-primary",
		`PRIMARY_S3_KEY_ID='read-key'`,
		"DR_S3_BUCKET=kamori-production-dr",
		"postgres://kamori_jobs:jobs@10.42.0.21:5432/kamori",
	} {
		if !strings.Contains(backup, expected) {
			t.Fatalf("backup environment is missing %q", expected)
		}
	}
}

func TestOpsComposeUsesPublishedGrafanaRepository(t *testing.T) {
	t.Parallel()

	compose, err := deploymentAsset("ops/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(compose, "grafana/grafana-oss:") {
		t.Fatal("ops compose uses the retired grafana-oss image repository")
	}
	if !strings.Contains(compose, "image: grafana/grafana:13.1.3") {
		t.Fatal("ops compose is missing the tested Grafana image pin")
	}
}

func TestOpsComposeRunsValkeyAsItsImageUser(t *testing.T) {
	t.Parallel()

	compose, err := deploymentAsset("ops/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Services map[string]struct {
			Image    string   `yaml:"image"`
			User     string   `yaml:"user"`
			ReadOnly bool     `yaml:"read_only"`
			Tmpfs    []string `yaml:"tmpfs"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(compose), &parsed); err != nil {
		t.Fatalf("ops compose is not valid YAML: %v", err)
	}
	valkey, ok := parsed.Services["valkey"]
	if !ok {
		t.Fatal("ops compose is missing the Valkey service")
	}
	if valkey.Image != "valkey/valkey:9.0.3-alpine" {
		t.Fatalf("Valkey image = %q, want the tested 9.0.3 Alpine image", valkey.Image)
	}
	if valkey.User != "999:1000" {
		t.Fatalf("Valkey user = %q, want the pinned image's valkey UID/GID", valkey.User)
	}
	if !valkey.ReadOnly {
		t.Fatal("Valkey root filesystem must remain read-only")
	}
	if len(valkey.Tmpfs) != 1 || !strings.HasPrefix(valkey.Tmpfs[0], "/data:") {
		t.Fatalf("Valkey tmpfs = %v, want a writable ephemeral /data mount", valkey.Tmpfs)
	}
}

func TestEdgeImageDropsTheUnneededPrivilegedPortCapability(t *testing.T) {
	t.Parallel()

	dockerfile, err := deploymentAsset("edge/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dockerfile, "setcap -r /usr/bin/caddy") {
		t.Fatal("edge image must remove Caddy's privileged-port file capability")
	}
	if !strings.Contains(dockerfile, `test -z "$(getcap /usr/bin/caddy)"`) {
		t.Fatal("edge image build must verify that Caddy has no remaining file capabilities")
	}
}

func TestEdgePreservesApplicationGeneratedCSP(t *testing.T) {
	t.Parallel()

	caddyfile, err := deploymentAsset("edge/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(caddyfile), "content-security-policy") {
		t.Fatal("edge must preserve SvelteKit's nonce-bearing CSP instead of replacing it")
	}
}

func TestWalArchiveAlertsExist(t *testing.T) {
	t.Parallel()
	requireAlerts(t, []wantedAlert{
		{
			"KamoriWalArchiveFailing",
			"expr: max(kamori_postgres_wal_archive_last_failure_timestamp_seconds) > max(kamori_postgres_wal_archive_last_success_timestamp_seconds)",
			"for: 10m",
			"severity: critical",
		},
		{
			"KamoriWalArchiveLagging",
			"expr: max(kamori_postgres_wal_archive_pending_segments) > 3",
			"for: 15m",
			"severity: warning",
		},
	})
}

// The metric and its steps are pinned by the server's test
// metrics_endpoint_has_no_dynamic_labels.
func TestOperatorSignInAlertsExist(t *testing.T) {
	t.Parallel()
	requireAlerts(t, []wantedAlert{
		{
			"KamoriOperatorPasskeyWithoutCode",
			`expr: sum(increase(kamori_operator_sign_in_failures_total{step="code"}[15m])) >= 5 or sum(increase(kamori_operator_sign_in_failures_total{step="code"}[1d])) >= 20`,
			"",
			"severity: critical",
		},
		{
			"KamoriOperatorSignInGuessing",
			`expr: sum(increase(kamori_operator_sign_in_failures_total{step=~"name|passkey"}[15m])) > 100`,
			"for: 5m",
			"severity: warning",
		},
	})
}

type wantedAlert struct{ name, expr, forDuration, severity string }

func requireAlerts(t *testing.T, wanted []wantedAlert) {
	t.Helper()
	alerts, err := deploymentAsset("ops/alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range wanted {
		start := strings.Index(alerts, "alert: "+want.name)
		if start < 0 {
			t.Fatalf("alert %s is missing", want.name)
		}
		rule := alerts[start:]
		if end := strings.Index(rule, "\n\n"); end >= 0 {
			rule = rule[:end]
		}
		for _, required := range []string{want.expr, want.forDuration, want.severity} {
			if !strings.Contains(rule, required) {
				t.Fatalf("%s is missing %q:\n%s", want.name, required, rule)
			}
		}
	}
}
