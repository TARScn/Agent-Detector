import { BaseEdge, type EdgeProps } from "@xyflow/react";

interface TopologyEdgeData {
  path?: string;
  active?: boolean;
}

export function TopologyEdge({ id, data, style, markerEnd }: EdgeProps) {
  const edgeData = data as TopologyEdgeData | undefined;
  const path = edgeData?.path;
  if (!path) {
    return null;
  }
  if (!edgeData?.active) {
    return <BaseEdge id={id} path={path} style={style} markerEnd={markerEnd} interactionWidth={0} />;
  }
  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        style={{ ...style, strokeDasharray: undefined }}
        markerEnd={markerEnd}
        interactionWidth={0}
      />
      <path
        d={path}
        className="aibom-edge-flow"
        fill="none"
        stroke="#b9e0ff"
        strokeWidth={2.4}
        strokeLinecap="round"
        strokeLinejoin="round"
        pointerEvents="none"
      />
    </>
  );
}
