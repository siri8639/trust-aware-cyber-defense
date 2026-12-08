import axios, { AxiosError } from "axios";

// Relative by default: the Vite proxy (development) or same-origin hosting keeps one origin.
const baseURL = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";
const TOKEN_KEY = "tacd.token";

export const api = axios.create({ baseURL, timeout: 120000 });

// The token lives in sessionStorage: it is gone when the tab closes.
export const tokenStore = {
  get: (): string | null => sessionStorage.getItem(TOKEN_KEY),
  set: (token: string) => sessionStorage.setItem(TOKEN_KEY, token),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(handler: () => void) {
  onUnauthorized = handler;
}

api.interceptors.request.use((config) => {
  const token = tokenStore.get();
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error: AxiosError) => {
    if (error.response?.status === 401 && !String(error.config?.url).includes("/auth/login")) onUnauthorized();
    return Promise.reject(error);
  },
);

type ErrorBody = { error?: { code?: string; message?: string; request_id?: string; details?: unknown } };

/** Turns any request failure into a short, user-facing sentence (with the request id when there is one). */
export function describeError(error: unknown): string {
  if (error instanceof AxiosError) {
    if (error.code === "ECONNABORTED") return "The backend did not answer in time.";
    if (!error.response) return "Cannot reach the backend. Is it running on port 8000?";
    const body = error.response.data as ErrorBody | undefined;
    const message = body?.error?.message;
    const id = body?.error?.request_id;
    if (message) return `${message}${id ? ` (request ${id})` : ""}`;
    return `The backend answered with HTTP ${error.response.status}.`;
  }
  return error instanceof Error ? error.message : "Unexpected error while contacting the backend.";
}

export function apiUrl(path: string): string {
  return `${baseURL}${path}`;
}

/** Downloads a file through the authenticated API (the browser never sees a token in a URL). */
export async function downloadFile(path: string, fallbackName: string) {
  const response = await api.get(path, { responseType: "blob" });
  const disposition = String(response.headers["content-disposition"] ?? "");
  const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? fallbackName;
  const url = URL.createObjectURL(response.data as Blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}
