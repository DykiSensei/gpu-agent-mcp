"""Reference resumable training script implementing the GPU Agent MCP checkpoint contract (P3.8)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import random
import time


def save_checkpoint(
    out_dir: pathlib.Path,
    *,
    step: int,
    w: list[float],
    v: list[float],
    rng_state: tuple,
) -> pathlib.Path:
    """Write checkpoint to temp file, fsync, atomically rename, and emit SHA-256 ready manifest."""
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_ckpt = out_dir / f"ckpt_step_{step}.tmp.json"
    final_ckpt = out_dir / f"ckpt_step_{step}.json"
    payload = json.dumps(
        {
            "format_version": 1,
            "step": step,
            "w": w,
            "v": v,
            "rng_state": [rng_state[0], list(rng_state[1]), rng_state[2]],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    with open(tmp_ckpt, "wb") as fp:
        fp.write(payload)
        fp.flush()
        os.fsync(fp.fileno())
    os.replace(tmp_ckpt, final_ckpt)

    manifest = {
        "format_version": 1,
        "step": step,
        "parts": [
            {
                "path": final_ckpt.name,
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        ],
    }
    tmp_m = out_dir / f"ckpt_step_{step}.manifest.tmp.json"
    final_m = out_dir / f"ckpt_step_{step}.manifest.json"
    tmp_m.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    os.replace(tmp_m, final_m)
    return final_m


def load_verified_checkpoint(
    ckpt_path: pathlib.Path, expected_sha256: str
) -> tuple[int, list[float], list[float], tuple]:
    raw = ckpt_path.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != expected_sha256:
        raise ValueError(f"Checkpoint checksum mismatch: {actual_sha} != {expected_sha256}")
    doc = json.loads(raw.decode("utf-8"))
    rs = doc["rng_state"]
    return int(doc["step"]), list(doc["w"]), list(doc["v"]), (rs[0], tuple(rs[1]), rs[2])


def _make_dataset(dim: int = 8, n: int = 128) -> tuple[list[list[float]], list[float]]:
    r = random.Random(12345)
    true_w = [r.gauss(0.0, 1.0) for _ in range(dim)]
    xs = [[r.gauss(0.0, 1.0) for _ in range(dim)] for _ in range(n)]
    ys = [sum(x[j] * true_w[j] for j in range(dim)) + r.gauss(0.0, 0.05) for x in xs]
    return xs, ys


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--total-steps", type=int, default=40)
    parser.add_argument("--checkpoint-dir", type=pathlib.Path, default=pathlib.Path("checkpoints"))
    parser.add_argument("--save-interval-s", type=float, default=600.0)
    parser.add_argument("--save-every-steps", type=int, default=10)
    parser.add_argument("--resume-file", type=pathlib.Path, default=None)
    parser.add_argument("--resume-sha256", type=str, default=None)
    args = parser.parse_args()

    dim = 8
    xs, ys = _make_dataset(dim=dim)
    rng = random.Random(42)

    if args.resume_file:
        if not args.resume_sha256:
            raise ValueError("--resume-sha256 is required for safe verified resume")
        start_step, w, v, rng_state = load_verified_checkpoint(args.resume_file, args.resume_sha256)
        rng.setstate(rng_state)
    else:
        start_step = 0
        w = [rng.gauss(0.0, 0.1) for _ in range(dim)]
        v = [0.0] * dim

    last_save = time.monotonic()
    loss = 0.0
    lr, momentum, batch_size = 0.05, 0.9, 16
    for step in range(start_step + 1, args.total_steps + 1):
        idxs = [rng.randrange(len(xs)) for _ in range(batch_size)]
        grad = [0.0] * dim
        loss = 0.0
        for i in idxs:
            pred = sum(xs[i][j] * w[j] for j in range(dim))
            diff = pred - ys[i]
            loss += diff * diff
            for j in range(dim):
                grad[j] += (2.0 / batch_size) * diff * xs[i][j]
        loss /= batch_size
        for j in range(dim):
            v[j] = momentum * v[j] + grad[j]
            w[j] = w[j] - lr * v[j]

        if step % args.save_every_steps == 0 or (time.monotonic() - last_save) >= args.save_interval_s:
            save_checkpoint(args.checkpoint_dir, step=step, w=w, v=v, rng_state=rng.getstate())
            last_save = time.monotonic()

    summary = {
        "final_step": args.total_steps,
        "loss": loss,
        "w_sha256": hashlib.sha256(json.dumps(w).encode("utf-8")).hexdigest(),
    }
    pathlib.Path("metrics.json").write_text(json.dumps(summary), encoding="utf-8")
    print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
