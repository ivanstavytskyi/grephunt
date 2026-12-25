import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cloud, ExternalLink, LoaderCircle } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  cancelSnykLogin,
  connectSnykToken,
  disconnectSnyk,
  fetchSnykStatus,
  startSnykLogin,
  type SnykStatus,
} from "@/lib/api";

const POPUP_NAME = "grephunt-snyk-login";
const POPUP_FEATURES = "popup,width=560,height=720";
const TOKEN_PAGE = "https://app.snyk.io/account";

/** Only Snyk's own authorization page may be opened. */
export function isSnykAuthUrl(value: string | null | undefined): value is string {
  if (!value) return false;
  try {
    const url = new URL(value);
    const host = url.hostname.toLowerCase();
    return (
      url.protocol === "https:" &&
      (host === "snyk.io" || host.endsWith(".snyk.io")) &&
      url.pathname.endsWith("/oauth2/authorize")
    );
  } catch {
    return false;
  }
}

function waitingPage(popup: Window) {
  try {
    popup.document.title = "Connecting to Snyk";
    popup.document.body.style.cssText = "font-family: system-ui, sans-serif; padding: 32px; color: #222";
    popup.document.body.textContent = "Opening the Snyk sign-in page…";
  } catch {
    // The window already shows Snyk's page.
  }
}

export function SnykConnect({ onChange }: { onChange?: (status: SnykStatus) => void }) {
  const queryClient = useQueryClient();
  const popup = useRef<Window | null>(null);
  const [token, setToken] = useState("");
  const [showToken, setShowToken] = useState(false);
  const status = useQuery({
    queryKey: ["snyk"],
    queryFn: fetchSnykStatus,
    refetchInterval: (query) => {
      const login = query.state.data?.login;
      return login === "preparing" || login === "waiting" ? 1500 : false;
    },
  });
  const data = status.data;
  const busy = data?.login === "preparing" || data?.login === "waiting";
  // The browser OAuth popup only works when the console runs on the same machine. On a server
  // (production) the CLI's 127.0.0.1 callback is unreachable, so connect with a Snyk API token.
  const remote = data ? data.local === false : false;

  useEffect(() => {
    if (data) onChange?.(data);
  }, [data, onChange]);

  useEffect(() => {
    if (!data) return;
    const window_ = popup.current;
    if (data.login === "waiting" && isSnykAuthUrl(data.url) && window_ && !window_.closed) {
      try {
        if (window_.location.href !== data.url) window_.location.href = data.url;
      } catch {
        // Cross-origin: the window is already on Snyk's page.
      }
    }
    if (data.connected && data.login === "connected") {
      if (window_ && !window_.closed) window_.close();
      popup.current = null;
    }
    if (data.login === "failed" && window_ && !window_.closed) {
      window_.close();
      popup.current = null;
    }
  }, [data]);

  const refresh = (next: SnykStatus) => queryClient.setQueryData(["snyk"], next);

  const connect = useMutation({
    mutationFn: startSnykLogin,
    onSuccess: refresh,
    onError: (error: Error) => {
      popup.current?.close();
      popup.current = null;
      toast.error(error.message);
    },
  });
  const cancel = useMutation({ mutationFn: cancelSnykLogin, onSuccess: refresh });
  const disconnect = useMutation({
    mutationFn: disconnectSnyk,
    onSuccess: (next) => {
      refresh(next);
      toast.success("Snyk disconnected");
    },
  });
  const connectToken = useMutation({
    mutationFn: () => connectSnykToken(token.trim()),
    onSuccess: (next) => {
      refresh(next);
      setToken("");
      setShowToken(false);
      toast.success("Snyk connected");
    },
    onError: (error: Error) => toast.error(error.message),
  });

  const onConnect = () => {
    if (remote) {
      // On a server the OAuth popup cannot complete, so reveal the token field instead.
      setShowToken(true);
      return;
    }
    // Local: opened in the click itself, so the browser does not block it. It moves to Snyk's page when the CLI prints it.
    const opened = window.open("", POPUP_NAME, POPUP_FEATURES);
    if (opened) waitingPage(opened);
    popup.current = opened;
    connect.mutate();
  };

  const onCancel = () => {
    popup.current?.close();
    popup.current = null;
    cancel.mutate();
  };

  const onSaveToken = () => {
    if (token.trim() && !connectToken.isPending) connectToken.mutate();
  };

  const onHideToken = () => {
    setShowToken(false);
    setToken("");
    connectToken.reset();
  };

  return (
    <div className="rounded-lg border border-ink-line bg-ink-panel px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2">
          <Cloud className="mt-0.5 size-4 text-ink-muted" aria-hidden="true" />
          <div>
            <p className="text-sm">Snyk</p>
            <p className="text-xs leading-5 text-ink-muted">
              {data?.connected
                ? "Connected. Snyk scanners upload project data to Snyk: Code sends the source, Open Source sends the dependency list."
                : remote
                  ? "Snyk Code and Snyk Open Source run in Snyk's cloud and need a Snyk account. On a server, connect with a Snyk API token."
                  : "Snyk Code and Snyk Open Source run in Snyk's cloud and need a Snyk account."}
            </p>
          </div>
        </div>
        {data?.connected ? (
          <Button type="button" variant="outline" size="sm" disabled={disconnect.isPending} onClick={() => disconnect.mutate()}>
            Disconnect Snyk
          </Button>
        ) : busy ? (
          <Button type="button" variant="outline" size="sm" onClick={onCancel}>
            <LoaderCircle className="size-3.5 animate-spin" aria-hidden="true" />
            Cancel
          </Button>
        ) : remote && showToken ? (
          <Button type="button" variant="outline" size="sm" disabled={connectToken.isPending} onClick={onHideToken}>
            Cancel
          </Button>
        ) : (
          <Button type="button" size="sm" disabled={connect.isPending || status.isLoading} onClick={onConnect}>
            Connect Snyk
          </Button>
        )}
      </div>

      {!data?.connected && remote && showToken && (
        // Not a <form>: this card sits inside the New scan form, and a nested form would submit
        // (and reload) the page instead of saving the token.
        <div className="mt-3 space-y-2">
          <label className="block">
            <span className="mb-1.5 block text-xs text-ink-muted">Snyk API token</span>
            <input
              type="password"
              value={token}
              autoComplete="off"
              aria-label="Snyk API token"
              placeholder="Paste your Snyk API token"
              disabled={connectToken.isPending}
              onChange={(event) => setToken(event.target.value)}
              onKeyDown={(event) => {
                // Enter would otherwise submit the surrounding New scan form.
                if (event.key === "Enter") {
                  event.preventDefault();
                  onSaveToken();
                }
              }}
              className="h-9 w-full rounded-md border border-ink-line bg-ink-bg px-3 text-sm outline-none focus-visible:ring-2 focus-visible:ring-signal/60 disabled:opacity-60"
            />
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <Button type="button" size="sm" disabled={connectToken.isPending || !token.trim()} onClick={onSaveToken}>
              Save
            </Button>
            <a
              className="inline-flex items-center gap-1 text-xs text-signal underline-offset-2 hover:underline"
              href={TOKEN_PAGE}
              target="_blank"
              rel="noopener noreferrer"
            >
              Get a token from Snyk
              <ExternalLink className="size-3" aria-hidden="true" />
            </a>
          </div>
          {connectToken.isPending && (
            <p className="flex items-center gap-2 text-xs text-ink-muted">
              <LoaderCircle className="size-3.5 animate-spin text-signal/70" aria-hidden="true" />
              Checking the token…
            </p>
          )}
          {connectToken.isError && (
            <p className="text-xs text-rose-300">{(connectToken.error as Error).message}</p>
          )}
        </div>
      )}

      {data?.login === "preparing" && (
        <p className="mt-2 text-xs text-ink-muted">Getting the Snyk CLI {data.cli_version} (first time only, about 190 MB)…</p>
      )}
      {data?.login === "waiting" && (
        <p className="mt-2 text-xs leading-5 text-ink-muted">
          Sign in on the Snyk page in the popup and allow access. This page updates by itself.{" "}
          {isSnykAuthUrl(data.url) && (
            <a
              className="inline-flex items-center gap-1 text-signal underline-offset-2 hover:underline"
              href={data.url}
              target={POPUP_NAME}
              rel="noopener noreferrer"
            >
              Open the Snyk sign-in page
              <ExternalLink className="size-3" aria-hidden="true" />
            </a>
          )}
        </p>
      )}
      {data?.login === "failed" && data.error && <p className="mt-2 text-xs text-rose-300">{data.error}</p>}
    </div>
  );
}
