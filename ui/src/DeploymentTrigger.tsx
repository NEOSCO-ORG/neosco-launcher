import { lazy, Suspense, useState } from "react";
import { deploymentAction } from "./deploymentAction";
import { RowActionButton } from "./shared";
import type { DeploymentProps } from "./Deployment";

const LazyDeployment = lazy(() =>
  import("./Deployment").then((m) => ({ default: m.Deployment })),
);

export function DeploymentTrigger(props: DeploymentProps) {
  const [openRequest, setOpenRequest] = useState(0);
  const [pending, setPending] = useState(false);
  const action = deploymentAction(props);
  const open = () => setOpenRequest((n) => n + 1);

  return (
    <>
      {props.context ? (
        <RowActionButton
          context={props.context}
          disabled={pending}
          onClick={open}
        >
          {action}
        </RowActionButton>
      ) : (
        <button disabled={pending} onClick={open}>
          {action}
        </button>
      )}
      {openRequest > 0 && (
        <Suspense
          fallback={
            <span role="status" className="sr-only">
              Loading deployment…
            </span>
          }
        >
          <LazyDeployment
            {...props}
            openRequest={openRequest}
            onPendingChange={setPending}
          />
        </Suspense>
      )}
    </>
  );
}
