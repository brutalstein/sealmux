export type TtlState = "none" | "healthy" | "expiring" | "expired" | "unknown";

export interface TtlCountdown {
  label: string;
  state: TtlState;
  remainingSeconds: number | null;
}

function pad2(value: number): string {
  return String(value).padStart(2, "0");
}

export function formatDurationSeconds(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(totalSeconds));
  const days = Math.floor(safe / 86400);
  const hours = Math.floor((safe % 86400) / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const seconds = safe % 60;

  if (days > 0) {
    return `${days}d ${pad2(hours)}h ${pad2(minutes)}m`;
  }
  if (hours > 0) {
    return `${hours}h ${pad2(minutes)}m ${pad2(seconds)}s`;
  }
  if (minutes > 0) {
    return `${minutes}m ${pad2(seconds)}s`;
  }
  return `${seconds}s`;
}

export function formatTtlCountdown(
  expiresAt: string | null,
  nowMs: number = Date.now(),
): TtlCountdown {
  if (expiresAt === null) {
    return { label: "No expiry", state: "none", remainingSeconds: null };
  }

  const targetMs = Date.parse(expiresAt);
  if (Number.isNaN(targetMs)) {
    return { label: "Invalid timestamp", state: "unknown", remainingSeconds: null };
  }

  const diffMs = targetMs - nowMs;
  if (diffMs <= 0) {
    return { label: "Expired", state: "expired", remainingSeconds: 0 };
  }

  const remainingSeconds = Math.ceil(diffMs / 1000);
  const state: TtlState = remainingSeconds <= 300 ? "expiring" : "healthy";

  return {
    label: formatDurationSeconds(remainingSeconds),
    state,
    remainingSeconds,
  };
}

export function formatTimestamp(iso: string | null): string {
  if (!iso) {
    return "—";
  }
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) {
    return iso;
  }
  return new Date(ms).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function formatRelativeTime(
  iso: string | null,
  nowMs: number = Date.now(),
): string {
  if (!iso) {
    return "Never";
  }
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) {
    return iso;
  }
  const diffSecs = Math.round((nowMs - ms) / 1000);
  if (diffSecs < 5) {
    return "Just now";
  }
  if (diffSecs < 60) {
    return `${diffSecs}s ago`;
  }
  const diffMins = Math.floor(diffSecs / 60);
  if (diffMins < 60) {
    return `${diffMins}m ago`;
  }
  const diffHours = Math.floor(diffMins / 60);
  if (diffHours < 24) {
    return `${diffHours}h ago`;
  }
  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays}d ago`;
}
