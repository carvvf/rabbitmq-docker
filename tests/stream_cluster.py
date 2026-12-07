"""Disposable native TLS/mixed-binary/reconnection qualification, never a deployment."""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def run(*arguments, **kwargs):
    result = subprocess.run(arguments, text=True, capture_output=True, check=False,
                            timeout=kwargs.pop("timeout", 180), **kwargs)
    if result.returncode:
        raise RuntimeError(
            f"Native fixture request failed ({arguments[:3]}):\n{result.stdout}\n{result.stderr}"
        )
    return result.stdout.strip()


def eventually(observe, accepts, description, timeout=180):
    deadline = time.monotonic() + timeout
    while True:
        value = observe()
        if accepts(value):
            return value
        if time.monotonic() >= deadline:
            raise RuntimeError(description + ": " + str(value))
        time.sleep(2)


def qualify(image, cycles):
    suffix = secrets.token_hex(6)
    prefix = "rabbitmq-stream-test-" + suffix
    names = [prefix + f"-{i}" for i in range(3)]
    hosts = [f"broker-{i}" for i in range(3)]
    network, client, stock = prefix, prefix + "-client", prefix + "-stock"
    volumes = []
    report = {"image": image, "cycles": [], "mixed_rollout": [], "confirmed_per_queue": 0}
    logs = ROOT / "build" / prefix
    logs.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix=prefix) as directory:
        work = Path(directory)
        work.chmod(0o755)
        try:
            run("docker", "build", "--load", "-t", client, str(ROOT / "tests/client"))
            # The control differs only in the coordinator module, compiled from
            # the locked original source by the same OTP compiler as the fix.
            control = (f"FROM {image}\n"
                       "RUN cp /usr/share/rabbitmq-build/native-patch/original/rabbit_stream_coordinator.beam "
                       "/opt/rabbitmq/plugins/rabbit-${RABBITMQ_VERSION}/ebin/rabbit_stream_coordinator.beam\n"
                       'LABEL io.github.carvvf.rabbitmq-docker.native-patch.id="stock-test-control"\n')
            run("docker", "build", "--builder", "default", "--load", "-t", stock, "-", input=control)
            run("docker", "network", "create", "--internal", network)
            run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(work / "ca.key"), "-out", str(work / "ca.crt"),
                "-subj", "/CN=StreamRecoveryTestCA", "-days", "1",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
            cookie = secrets.token_hex(32)
            (work / "cluster.cookie").write_text(cookie + "\n")
            (work / "cluster.cookie").chmod(0o600)
            for i, host in enumerate(hosts):
                run("openssl", "req", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(work / f"{host}.key"), "-out", str(work / f"{host}.csr"),
                    "-subj", "/CN=" + host)
                extensions = work / "extensions"
                extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                                      "keyUsage=critical,digitalSignature,keyEncipherment\n"
                                      "extendedKeyUsage=serverAuth,clientAuth\n"
                                      f"subjectAltName=DNS:{host}\n")
                run("openssl", "x509", "-req", "-in", str(work / f"{host}.csr"),
                    "-CA", str(work / "ca.crt"), "-CAkey", str(work / "ca.key"),
                    "-CAcreateserial", "-out", str(work / f"{host}.crt"),
                    "-days", "1", "-extfile", str(extensions))
                options = (f'{{cacertfile,"/tls/ca.crt"}},{{certfile,"/tls/{host}.crt"}},'
                           f'{{keyfile,"/tls/{host}.key"}},{{verify,verify_peer}}')
                (work / f"{host}.distribution.config").write_text(
                    f"[{{server,[{options},{{fail_if_no_peer_cert,true}}]}},"
                    f"{{client,[{options}]}}].\n")
                configuration = (
                    "listeners.tcp = none\nlisteners.ssl.default = 5671\n"
                    "ssl_options.cacertfile = /tls/ca.crt\n"
                    f"ssl_options.certfile = /tls/{host}.crt\n"
                    f"ssl_options.keyfile = /tls/{host}.key\n"
                    "ssl_options.verify = verify_peer\nssl_options.fail_if_no_peer_cert = false\n"
                    "cluster_formation.peer_discovery_backend = classic_config\n"
                    "cluster_partition_handling = pause_minority\n"
                    "prevent_startup_if_node_was_reset = true\n"
                    + "".join(f"cluster_formation.classic_config.nodes.{j+1} = rabbit@{h}\n"
                              for j, h in enumerate(hosts)))
                (work / f"{host}.conf").write_text(configuration)
                volume = prefix + f"-volume-{i}"
                run("docker", "volume", "create", "--label", prefix, volume)
                volumes.append(volume)
                run("docker", "run", "--rm", "--network", "none", "--entrypoint", "sh",
                    "-v", f"{work / 'cluster.cookie'}:/cookie:ro",
                    "-v", f"{volume}:/var/lib/rabbitmq", image, "-ec",
                    "install -o 999 -g 999 -m 400 /cookie /var/lib/rabbitmq/.erlang.cookie")
            # Disposable fixture keys must be readable by the broker UID.
            for path in work.iterdir():
                if path.name not in ("ca.key", "cluster.cookie"):
                    path.chmod(0o644)

            def launch(i, selected):
                host = hosts[i]
                erl = f"+S 1:1 -proto_dist inet_tls -ssl_dist_optfile /tls/{host}.distribution.config"
                run("docker", "run", "-d", "--name", names[i], "--hostname", host,
                    "--label", prefix, "--network", network, "--network-alias", host,
                    "--memory", "768m", "--cpus", "1", "--pids-limit", "256",
                    "--security-opt", "no-new-privileges",
                    "-e", "RABBITMQ_ERLANG_COOKIE=" + cookie,
                    "-e", "RABBITMQ_DEFAULT_USER=image-test",
                    "-e", "RABBITMQ_DEFAULT_PASS=image-test-password",
                    "-e", "RABBITMQ_NODENAME=rabbit@" + host,
                    "-e", "RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS=" + erl,
                    "-e", "RABBITMQ_CTL_ERL_ARGS=" + erl,
                    "-v", f"{work}:/tls:ro",
                    "-v", f"{work / (host + '.conf')}:/etc/rabbitmq/conf.d/90-stream-test.conf:ro",
                    "-v", f"{volumes[i]}:/var/lib/rabbitmq", selected)

            def ready(i):
                def check():
                    status = run("docker", "inspect", "--format", "{{.State.Status}}", names[i])
                    if status in ("exited", "dead"):
                        raise RuntimeError("The fixture broker exited during startup: " + names[i])
                    return subprocess.run(
                        ["docker", "exec", "--user", "999:999", names[i], "rabbitmq-diagnostics", "-q", "-t", "10",
                         "check_running"], capture_output=True, timeout=15).returncode == 0
                eventually(check, bool, "Broker did not return")

            def probe(i, mode, start=0, count=0):
                output = run("docker", "run", "--rm", "--network", network,
                             "-v", f"{work}:/tls:ro", "--entrypoint", "python", client,
                             "cluster_probe.py", hosts[i], mode, str(start), str(count))
                print(output, flush=True)

            def topology():
                return json.loads(run("docker", "exec", "--user", "999:999", names[0], "rabbitmqctl", "-q",
                                      "--timeout", "15", "--formatter=json", "list_queues",
                                      "name", "type", "members", "online"))

            def complete():
                eventually(topology,
                           lambda rows: len(rows) == 2 and all(len(r.get("online", [])) == 3
                                                             and len(r.get("members", [])) == 3
                                                             for r in rows),
                           "Original queue replicas did not return")
                def offsets():
                    return json.loads(run("docker", "exec", "--user", "999:999", names[0], "rabbitmq-streams", "-q",
                                          "--timeout", "15", "--formatter=json", "stream_status",
                                          "native-recovery.stream"))
                return eventually(
                    offsets,
                    lambda rows: len(rows) == 3 and all(
                        isinstance(r.get("committed_offset"), int)
                        and r["committed_offset"] >= report["confirmed_per_queue"] - 1
                        for r in rows), "Native stream commit progress did not return")

            for i in range(3):
                launch(i, stock)
            for i in range(3):
                ready(i)
            probe(0, "redelivery-contract")
            report["default_delivery_contract"] = True
            probe(0, "declare")
            probe(0, "publish", count=16)
            report["confirmed_per_queue"] = 16
            complete()
            for i in (2, 1, 0):
                run("docker", "stop", "--time", "30", names[i], timeout=45)
                run("docker", "rm", names[i])
                launch(i, image)
                ready(i)
                report["mixed_rollout"].append({"member": i, "progress": complete()})
                for member in range(3):
                    probe(member, "read", count=report["confirmed_per_queue"])
            expression = (
                "begin {_,ok,E}=rabbit_stream_coordinator:apply("
                "#{index=>1,term=>1,machine_version=>9,system_time=>1},"
                "{down,self(),noconnection},rabbit_stream_coordinator:init(#{})), E end."
            )
            report["loaded_module_effects"] = {}
            for i in range(3):
                # This evaluates only pure native functions on an independent value;
                # it does not submit a command to the live coordinator.
                effects = run("docker", "exec", "--user", "999:999", names[i],
                              "rabbitmqctl", "-q", "--timeout", "15", "eval", expression)
                if "{demonitor,node," not in effects or "{monitor,node," not in effects:
                    raise RuntimeError("The running broker did not load the corrected module")
                report["loaded_module_effects"][str(i)] = effects
            for cycle in range(cycles):
                victim = 1 + cycle % 2
                survivor = 3 - victim
                run("docker", "kill", "--signal", "KILL", names[victim])
                probe(survivor, "publish", start=report["confirmed_per_queue"], count=4)
                report["confirmed_per_queue"] += 4
                probe(survivor, "read", count=report["confirmed_per_queue"])
                run("docker", "start", names[victim])
                ready(victim)
                progress = complete()
                for member in range(3):
                    probe(member, "read", count=report["confirmed_per_queue"])
                report["cycles"].append({"victim": victim, "progress": progress})
                (logs / "report.json").write_text(json.dumps(report, indent=2) + "\n")
            # Only disposable fixture metadata is removed, after every payload proof.
            # Existing native markers must refuse implicit reseeding on the next boot.
            run("docker", "exec", "--user", "999:999", names[0], "rabbitmqctl", "-q",
                "--timeout", "30", "delete_user", "image-test")
            run("docker", "exec", "--user", "999:999", names[0], "rabbitmqctl", "-q",
                "--timeout", "30", "delete_vhost", "/")
            for name in names:
                run("docker", "exec", "--user", "999:999", name, "sh", "-ec",
                    'test -f "/var/lib/rabbitmq/mnesia/$RABBITMQ_NODENAME/node_initialized.marker"')
                run("docker", "stop", "--time", "30", name, timeout=45)
            for name in reversed(names):
                run("docker", "start", name)
            def reset_logs():
                outputs = []
                for name in names:
                    result = subprocess.run(["docker", "logs", name], text=True,
                                            capture_output=True, check=True, timeout=15)
                    outputs.append(result.stdout + result.stderr)
                return outputs
            eventually(reset_logs,
                       lambda outputs: any("cluster_already_initialized_but_tables_empty" in out
                                           for out in outputs),
                       "The native reset protection did not refuse empty fixture metadata", timeout=120)
            report["native_reset_refused"] = True
            report["complete"] = True
        finally:
            for name in names:
                state = subprocess.run(["docker", "inspect", name], capture_output=True, text=True)
                if state.returncode == 0:
                    output = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
                    (logs / (name + ".log")).write_text(output.stdout + output.stderr)
                    run("docker", "rm", "-f", name)
            for volume in volumes:
                run("docker", "volume", "rm", volume)
            existing = run("docker", "network", "ls", "--format", "{{.Name}}").splitlines()
            if network in existing:
                run("docker", "network", "rm", network)
            existing = run("docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}").splitlines()
            for tag in (client, stock):
                if tag + ":latest" in existing:
                    run("docker", "image", "rm", tag)
            report["fixture_cleanup_complete"] = True
            (logs / "report.json").write_text(json.dumps(report, indent=2) + "\n")
            print(f"Native stream cluster evidence: {logs}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--cycles", type=int, default=6)
    args = parser.parse_args()
    if not 1 <= args.cycles <= 30:
        parser.error("The fault cycle count must be between 1 and 30")
    qualify(args.image, args.cycles)
