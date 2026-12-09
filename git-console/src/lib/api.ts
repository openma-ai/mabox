import { getActiveGitConnectionSettings } from "./connection";
import { demoBackend } from "./demo-data";
import type {
  AttachTarget,
  BakeMirrorResponse,
  ChangeDetail,
  ChangesListResponse,
  DatasetExportRequest,
  DatasetExportResponse,
  DeployChangeRequest,
  DeployChangeResponse,
  HealthzResponse,
  MergeChangeRequest,
  MergeChangeResponse,
  MergeQueueSnapshot,
  MirrorsListResponse,
  RegisterMirrorRequest,
  RegisterMirrorResponse,
  RepoRefsResponse,
  RepoWalResponse,
  RunIssueRequest,
  RunIssueResponse,
  TrajectoriesListResponse,
  TrajectoryDetail,
} from "./types";

export class MaboxGitApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "MaboxGitApiError";
    this.status = status;
  }
}

function buildUrl(path: string, query?: Record<string, string | undefined>): string {
  const { endpoint } = getActiveGitConnectionSettings();
  const base = endpoint ? endpoint.replace(/\/+$/, "") : "";
  const qs = new URLSearchParams();
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== "") qs.set(k, v);
    }
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return `${base}${path}${suffix}`;
}

async function requestJson<T>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    query?: Record<string, string | undefined>;
    signal?: AbortSignal;
  } = {},
): Promise<T> {
  const { token } = getActiveGitConnectionSettings();
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const resp = await fetch(buildUrl(path, options.query), {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    signal: options.signal,
  });

  const text = await resp.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!resp.ok) {
    const errMsg =
      typeof parsed === "object" && parsed !== null && "error" in parsed
        ? String((parsed as { error: unknown }).error)
        : typeof parsed === "string" && parsed.trim()
          ? parsed.trim()
          : `HTTP ${resp.status}`;
    throw new MaboxGitApiError(resp.status, errMsg);
  }

  return parsed as T;
}

function isDemoMode(): boolean {
  return getActiveGitConnectionSettings().demoMode;
}

export const maboxGitApi = {
  async getHealthz(signal?: AbortSignal): Promise<HealthzResponse> {
    if (isDemoMode()) return demoBackend.getHealthz();
    return requestJson<HealthzResponse>("/healthz", { signal });
  },

  async listMirrors(signal?: AbortSignal): Promise<MirrorsListResponse> {
    if (isDemoMode()) return demoBackend.listMirrors();
    return requestJson<MirrorsListResponse>("/v1/mirrors", { signal });
  },

  async registerMirror(req: RegisterMirrorRequest): Promise<RegisterMirrorResponse> {
    if (isDemoMode()) return demoBackend.registerMirror(req);
    return requestJson<RegisterMirrorResponse>("/v1/mirrors", { method: "POST", body: req });
  },

  async bakeMirror(owner: string, repo: string, commitSha?: string): Promise<BakeMirrorResponse> {
    if (isDemoMode()) return demoBackend.bakeMirror(owner, repo);
    return requestJson<BakeMirrorResponse>(
      `/v1/mirrors/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/bake`,
      {
        method: "POST",
        body: commitSha ? { commit_sha: commitSha } : {},
      },
    );
  },

  async listChanges(repoId?: string, signal?: AbortSignal): Promise<ChangesListResponse> {
    if (isDemoMode()) return demoBackend.listChanges(repoId);
    return requestJson<ChangesListResponse>("/v1/changes", {
      query: { repo_id: repoId },
      signal,
    });
  },

  async getChangeDetail(changeId: string, signal?: AbortSignal): Promise<ChangeDetail> {
    if (isDemoMode()) return demoBackend.getChangeDetail(changeId);
    return requestJson<ChangeDetail>(`/v1/changes/${encodeURIComponent(changeId)}`, { signal });
  },

  async getAttachTarget(changeId: string, signal?: AbortSignal): Promise<AttachTarget> {
    if (isDemoMode()) return demoBackend.getAttachTarget(changeId);
    return requestJson<AttachTarget>(`/v1/changes/${encodeURIComponent(changeId)}/attach`, {
      signal,
    });
  },

  async deployChange(changeId: string, req: DeployChangeRequest): Promise<DeployChangeResponse> {
    if (isDemoMode()) return demoBackend.deployChange(changeId, req);
    return requestJson<DeployChangeResponse>(`/v1/changes/${encodeURIComponent(changeId)}/deploy`, {
      method: "POST",
      body: req,
    });
  },

  async mergeChange(
    changeId: string,
    req: MergeChangeRequest = {},
  ): Promise<MergeChangeResponse> {
    if (isDemoMode()) return demoBackend.mergeChange(changeId);
    return requestJson<MergeChangeResponse>(`/v1/changes/${encodeURIComponent(changeId)}/merge`, {
      method: "POST",
      body: req,
    });
  },

  async runIssue(req: RunIssueRequest): Promise<RunIssueResponse> {
    if (isDemoMode()) return demoBackend.runIssue(req);
    return requestJson<RunIssueResponse>(`/v1/issues/${encodeURIComponent(req.issue_id)}/run`, {
      method: "POST",
      body: req,
    });
  },

  async getMergeQueue(repoId?: string, signal?: AbortSignal): Promise<MergeQueueSnapshot> {
    if (isDemoMode()) return demoBackend.getMergeQueue();
    return requestJson<MergeQueueSnapshot>("/v1/merge-queue", {
      query: { repo_id: repoId },
      signal,
    });
  },

  async listTrajectories(repoId?: string, signal?: AbortSignal): Promise<TrajectoriesListResponse> {
    if (isDemoMode()) return demoBackend.listTrajectories();
    return requestJson<TrajectoriesListResponse>("/v1/trajectories", {
      query: { repo_id: repoId },
      signal,
    });
  },

  async getTrajectoryDetail(traceId: string, signal?: AbortSignal): Promise<TrajectoryDetail> {
    if (isDemoMode()) return demoBackend.getTrajectoryDetail(traceId);
    return requestJson<TrajectoryDetail>(`/v1/trajectories/${encodeURIComponent(traceId)}`, {
      signal,
    });
  },

  async exportDatasets(req: DatasetExportRequest): Promise<DatasetExportResponse> {
    if (isDemoMode()) return demoBackend.exportDatasets(req);
    return requestJson<DatasetExportResponse>("/v1/datasets/export", {
      method: "POST",
      body: req,
    });
  },

  async getRepoRefs(owner: string, repo: string, signal?: AbortSignal): Promise<RepoRefsResponse> {
    if (isDemoMode()) return demoBackend.getRepoRefs(owner, repo);
    return requestJson<RepoRefsResponse>(
      `/v1/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/refs`,
      { signal },
    );
  },

  async getRepoWal(owner: string, repo: string, signal?: AbortSignal): Promise<RepoWalResponse> {
    if (isDemoMode()) return demoBackend.getRepoWal(owner, repo);
    return requestJson<RepoWalResponse>(
      `/v1/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/wal`,
      { signal },
    );
  },
};
