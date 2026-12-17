"use client";

import { useState, type SyntheticEvent } from "react";

import { Button } from "@/design-system/button/Button";
import { Icon } from "@/design-system/icon/Icon";
import { TextField } from "@/design-system/text-field/TextField";

/** The default place of the token file (`$XDG_STATE_HOME/luigi/api-token` when that is set). */
export const defaultTokenFilePath = "~/.local/state/luigi/api-token";

/** Props of {@link TokenEntry}. */
export interface TokenEntryProps {
  /** Sends the pasted token; the page checks it with the API and shows the outcome. */
  onConnect: (token: string) => void;
  /** Shows the button as busy while the token is checked. */
  checking?: boolean;
  /** Why the last attempt failed, such as a rejected token or no answer from Luigi. */
  error?: string;
  /** Set when the API refused the token this tab had (the server restarted, for example). */
  wasRejected?: boolean;
}

const codeClassName = "rounded-sm bg-surface px-xs font-mono text-mono-md text-on-surface";

/**
 * Asks for the API token of `luigi serve` once per browser session (ADR-0065), in the style of
 * the owner's sign-in design. It explains where the token file is; the token is typed into a
 * password field and never shown, logged or put in a URL.
 */
export function TokenEntry({
  onConnect,
  checking = false,
  error,
  wasRejected = false,
}: TokenEntryProps) {
  const [token, setToken] = useState("");
  const [emptyError, setEmptyError] = useState<string | undefined>(undefined);

  const submit = (event: SyntheticEvent<HTMLFormElement, SubmitEvent>) => {
    event.preventDefault();
    if (token.trim() === "") {
      setEmptyError("Paste the token from the token file.");
      return;
    }
    setEmptyError(undefined);
    onConnect(token);
  };

  return (
    <div className="flex justify-center py-xl">
      <section
        aria-labelledby="token-entry-title"
        className="flex w-full max-w-md flex-col gap-xl rounded-lg border border-outline bg-surface-container p-2xl"
      >
        <div className="flex flex-col items-center gap-sm text-center">
          {/* A plain img: no image optimiser in the static export, and a strict CSP (ADR-0064). */}
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img
            src="/luigi-logo-64.png"
            alt=""
            width={48}
            height={48}
            className="h-12 w-12 rounded-md border border-outline object-cover"
          />
          <h1 id="token-entry-title" className="font-headline text-headline-lg text-on-surface">
            Connect to Luigi
          </h1>
          <p className="text-body-md text-on-surface-variant">
            Enter the API token of <code className={codeClassName}>luigi serve</code>. Luigi asks
            for it once per browser tab.
          </p>
        </div>

        {wasRejected && (
          <p
            role="status"
            className="flex items-start gap-sm rounded border border-amber-caution/60 bg-amber-caution/10 p-md text-body-md text-on-surface"
          >
            <Icon name="key_off" className="text-title-md text-amber-caution" />
            <span>
              Luigi no longer accepts the token this tab had, usually because{" "}
              <code className={codeClassName}>luigi serve</code> restarted and wrote a new one.
            </span>
          </p>
        )}

        <div className="flex flex-col gap-sm text-body-md text-on-surface-variant">
          <h2 className="text-label-lg text-on-surface">Where is the token?</h2>
          <p>
            When it starts, <code className={codeClassName}>luigi serve</code> writes a new token to
            a file only your user can read and prints the file&apos;s path. By default it is{" "}
            <code className={codeClassName}>{defaultTokenFilePath}</code> (or{" "}
            <code className={codeClassName}>$XDG_STATE_HOME/luigi/api-token</code>). Open it and
            copy its one line.
          </p>
        </div>

        <form className="flex flex-col gap-md" onSubmit={submit} noValidate>
          <TextField
            label="API token"
            type="password"
            name="api-token"
            autoComplete="off"
            spellCheck={false}
            monospace
            value={token}
            onChange={(event) => {
              setToken(event.target.value);
            }}
            hint="Kept in this tab's session storage only: closing the tab forgets it."
            error={emptyError ?? error}
          />
          <Button type="submit" variant="accent" size="lg" loading={checking}>
            Connect
          </Button>
        </form>
      </section>
    </div>
  );
}
