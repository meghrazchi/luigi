"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter } from "next/navigation";

import { ButtonLink } from "@/components/catalog/button-link/ButtonLink";
import { targetHref } from "@/components/catalog/catalog-routes";
import { PageHeader } from "@/components/page-header/PageHeader";
import { AddTargetForm } from "@/components/targets/add-target-form/AddTargetForm";
import type { AddTargetRequest } from "@/components/targets/add-target-form/target-draft";
import type { ApiError, ApiSchema } from "@/data/api-client/api-client";
import { useApiSession } from "@/data/api-session/ApiSessionProvider";
import { Panel } from "@/design-system/panel/Panel";

import { LiveOffNotice } from "../../_catalog-targets/LiveOffNotice";
import { ProblemState } from "../../_catalog-targets/ProblemState";

/** Writes a target configuration with `POST /targets`, as `luigi target add`. */
export function AddTargetView() {
  const router = useRouter();
  const { client } = useApiSession();
  const queryClient = useQueryClient();
  const save = useMutation<ApiSchema<"AddedTarget">, ApiError, AddTargetRequest>({
    mutationFn: (body) => client.post("/targets", { body }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["api", "/targets"] }),
  });
  return (
    <>
      <PageHeader
        title="Add app target"
        job="Describe how Luigi talks to our app, safely and within budget."
      />
      <LiveOffNotice />
      {save.isError && <ProblemState title="The target was not saved" error={save.error} />}
      {save.data === undefined ? (
        <AddTargetForm
          onSubmit={(body) => {
            save.mutate(body);
          }}
          onCancel={() => {
            router.push("/targets/");
          }}
          submitting={save.isPending}
        />
      ) : (
        <Panel
          title="Target saved"
          description="The configuration is written. Nothing has been sent to your app."
        >
          <p className="text-body-md">
            <span className="font-mono text-mono-md">{save.data.target_id}</span> is in{" "}
            <span className="break-all font-mono text-mono-sm">{save.data.path}</span>.
          </p>
          <h3 className="text-label-lg text-on-surface">Next steps</h3>
          <ul className="flex list-disc flex-col gap-xs pl-lg text-body-md">
            {save.data.next_steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ul>
          <div className="flex flex-wrap items-center gap-sm">
            <ButtonLink href={targetHref(save.data.target_id)} variant="primary">
              Check it now
            </ButtonLink>
            <Link href="/targets/" className="text-label-lg text-telemetry-blue hover:underline">
              Back to targets
            </Link>
          </div>
        </Panel>
      )}
    </>
  );
}
