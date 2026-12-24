import type {
  AibomSettings,
  AibomState,
  FsListing,
  RedteamDossier,
  RiskTopology,
} from "./types";

const BASE = "/api/v1/aibom";

export class AibomApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "AibomApiError";
    this.status = status;
  }
}

async function errorFrom(response: Response): Promise<AibomApiError> {
  let detail = `HTTP ${response.status}`;
  try {
    const body = (await response.json()) as { detail?: unknown };
    if (typeof body?.detail === "string" && body.detail) {
      detail = body.detail;
    }
  } catch {
    // keep the status text
  }
  return new AibomApiError(detail, response.status);
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${BASE}${path}`, {
    cache: "no-store",
    ...init,
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...(init.headers || {}),
    },
  });
  if (!response.ok) {
    throw await errorFrom(response);
  }
  return (await response.json()) as T;
}

export function fetchAibomState(): Promise<AibomState> {
  return request<AibomState>("/state");
}

export function fetchAibomSettings(): Promise<AibomSettings> {
  return request<AibomSettings>("/settings");
}

export function updateAibomAutoUpdate(enabled: boolean): Promise<AibomSettings> {
  return request<AibomSettings>("/settings", {
    method: "PUT",
    body: JSON.stringify({ auto_update_offline_db: enabled }),
  });
}

export function startAibomScan(directory: string): Promise<AibomState> {
  return request<AibomState>("/scans", {
    method: "POST",
    body: JSON.stringify({ directory }),
  });
}

export function startAibomSetup(): Promise<AibomState> {
  return request<AibomState>("/setup", { method: "POST" });
}

export async function fetchAibomTopology(): Promise<RiskTopology | null> {
  const response = await fetch(`${BASE}/topology`, { cache: "no-store" });
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw await errorFrom(response);
  }
  return (await response.json()) as RiskTopology;
}

export async function fetchAibomDossier(): Promise<RedteamDossier | null> {
  const response = await fetch(`${BASE}/dossier`, { cache: "no-store" });
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw await errorFrom(response);
  }
  return (await response.json()) as RedteamDossier;
}

export function fetchAibomDirectory(path?: string): Promise<FsListing> {
  const query = path ? `?path=${encodeURIComponent(path)}` : "";
  return request<FsListing>(`/fs${query}`);
}
