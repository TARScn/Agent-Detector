import { MarkerType, type Edge, type Node } from "@xyflow/react";
import type { RiskTopology, TopologyNode } from "./types";

export const NODE_WIDTH = 204;
export const NODE_HEIGHT = 84;

const MAX_ROWS = 4;
const ROW_GAP = 36;
const SUBCOLUMN_GAP = 44;
const LAYER_GAP = 104;
const OUTER_LANE_GAP = 24;
const H_LANE_OFFSETS = [-12, -6, 0, 6, 12];
const V_LANE_OFFSETS = [-8, -4, 0, 4, 8];

interface Placement {
  x: number;
  y: number;
  column: number;
  row: number;
}

interface ColumnLayout {
  layer: number;
  nodes: TopologyNode[];
  left: number;
  right: number;
}

export interface RiskNodeData extends Record<string, unknown> {
  node: TopologyNode;
  highlighted: boolean;
  dimmed: boolean;
}

export type RiskFlowNode = Node<RiskNodeData, "risk">;

export interface LayoutResult {
  nodes: RiskFlowNode[];
  edges: Edge[];
}

function placeNodes(topology: RiskTopology): {
  placements: Map<string, Placement>;
  columns: ColumnLayout[];
} {
  const layers = new Map<number, TopologyNode[]>();
  for (const node of topology.nodes) {
    const list = layers.get(node.layer) ?? [];
    list.push(node);
    layers.set(node.layer, list);
  }

  const columns: ColumnLayout[] = [];
  for (const layer of [...layers.keys()].sort((left, right) => left - right)) {
    const nodes = [...(layers.get(layer) ?? [])].sort((left, right) =>
      left.id.localeCompare(right.id),
    );
    for (let start = 0; start < nodes.length; start += MAX_ROWS) {
      columns.push({
        layer,
        nodes: nodes.slice(start, start + MAX_ROWS),
        left: 0,
        right: 0,
      });
    }
  }

  let cursor = 0;
  columns.forEach((column, index) => {
    if (index > 0) {
      const previous = columns[index - 1];
      cursor =
        previous.right +
        (previous.layer === column.layer ? SUBCOLUMN_GAP : LAYER_GAP);
    }
    column.left = cursor;
    column.right = cursor + NODE_WIDTH;
    cursor = column.right;
  });

  const placements = new Map<string, Placement>();
  columns.forEach((column, columnIndex) => {
    const offset = Math.floor((MAX_ROWS - column.nodes.length) / 2);
    column.nodes.forEach((node, nodeIndex) => {
      const row = offset + nodeIndex;
      placements.set(node.id, {
        x: column.left,
        y: row * (NODE_HEIGHT + ROW_GAP),
        column: columnIndex,
        row,
      });
    });
  });

  return { placements, columns };
}

function verticalLaneAfter(columns: ColumnLayout[], columnIndex: number): number {
  const column = columns[columnIndex];
  if (columnIndex >= columns.length - 1) {
    return column.right + OUTER_LANE_GAP;
  }
  const next = columns[columnIndex + 1];
  return (column.right + next.left) / 2;
}

function verticalLaneBefore(columns: ColumnLayout[], columnIndex: number): number {
  const column = columns[columnIndex];
  if (columnIndex <= 0) {
    return column.left - OUTER_LANE_GAP;
  }
  const previous = columns[columnIndex - 1];
  return (previous.right + column.left) / 2;
}

function horizontalLaneY(gapIndex: number): number {
  return gapIndex * (NODE_HEIGHT + ROW_GAP) - ROW_GAP / 2;
}

function chooseHorizontalLane(sourceRow: number, targetRow: number): number {
  if (sourceRow === targetRow) {
    return sourceRow < MAX_ROWS - 1 ? sourceRow + 1 : sourceRow;
  }
  const low = Math.min(sourceRow, targetRow);
  const high = Math.max(sourceRow, targetRow);
  const sourceCenter = (sourceRow + 0.5) * (NODE_HEIGHT + ROW_GAP);
  const targetCenter = (targetRow + 0.5) * (NODE_HEIGHT + ROW_GAP);
  const middle = (sourceCenter + targetCenter) / 2;
  let bestGap = low + 1;
  let bestDistance = Number.POSITIVE_INFINITY;
  for (let gap = low + 1; gap <= high; gap += 1) {
    const distance = Math.abs(horizontalLaneY(gap) - middle);
    if (distance < bestDistance) {
      bestDistance = distance;
      bestGap = gap;
    }
  }
  return bestGap;
}

function formatCoord(value: number): string {
  return String(Math.round(value * 10) / 10);
}

function point(x: number, y: number): string {
  return `${formatCoord(x)} ${formatCoord(y)}`;
}

function buildEdgePath(
  source: Placement,
  target: Placement,
  columns: ColumnLayout[],
  edgeIndex: number,
): string {
  const startX = source.x + NODE_WIDTH;
  const startY = source.y + NODE_HEIGHT / 2;
  const endX = target.x;
  const endY = target.y + NODE_HEIGHT / 2;
  const verticalOffset = V_LANE_OFFSETS[edgeIndex % V_LANE_OFFSETS.length];
  const horizontalOffset = H_LANE_OFFSETS[edgeIndex % H_LANE_OFFSETS.length];

  if (target.column === source.column + 1) {
    if (source.row === target.row) {
      return `M ${point(startX, startY)} L ${point(endX, endY)}`;
    }
    const middleX = (startX + endX) / 2 + verticalOffset;
    return [
      `M ${point(startX, startY)}`,
      `L ${point(middleX, startY)}`,
      `L ${point(middleX, endY)}`,
      `L ${point(endX, endY)}`,
    ].join(" ");
  }

  const exitX = verticalLaneAfter(columns, source.column) + verticalOffset;
  const enterX = verticalLaneBefore(columns, target.column) + verticalOffset;
  const laneY =
    horizontalLaneY(chooseHorizontalLane(source.row, target.row)) + horizontalOffset;
  return [
    `M ${point(startX, startY)}`,
    `L ${point(exitX, startY)}`,
    `L ${point(exitX, laneY)}`,
    `L ${point(enterX, laneY)}`,
    `L ${point(enterX, endY)}`,
    `L ${point(endX, endY)}`,
  ].join(" ");
}

export function computeLayout(
  topology: RiskTopology,
  activePath: string[] | null,
): LayoutResult {
  const { placements, columns } = placeNodes(topology);
  const activeNodes = new Set(activePath ?? []);
  const activeEdges = new Set<string>();
  if (activePath) {
    for (let index = 0; index < activePath.length - 1; index += 1) {
      activeEdges.add(`${activePath[index]}=>${activePath[index + 1]}`);
    }
  }

  const nodes: RiskFlowNode[] = topology.nodes.map((node) => {
    const placement = placements.get(node.id) ?? { x: 0, y: 0, column: 0, row: 0 };
    return {
      id: node.id,
      type: "risk",
      position: { x: placement.x, y: placement.y },
      data: {
        node,
        highlighted: activePath ? activeNodes.has(node.id) : false,
        dimmed: activePath ? !activeNodes.has(node.id) : false,
      },
      draggable: false,
      selectable: false,
      connectable: false,
    };
  });

  const edges: Edge[] = [];
  topology.edges.forEach((edge, edgeIndex) => {
    const source = placements.get(edge.source);
    const target = placements.get(edge.target);
    if (!source || !target) {
      return;
    }
    const path = buildEdgePath(source, target, columns, edgeIndex);
    const edgeKey = `${edge.source}=>${edge.target}`;
    const onActivePath = activeEdges.has(edgeKey);
    let color = edge.in_scope ? "#8394ad" : "#cbd5e1";
    let opacity = edge.in_scope ? 0.95 : 0.8;
    let strokeWidth = edge.in_scope ? 1.6 : 1.4;
    let dashed = edge.dashed;
    if (activePath) {
      if (onActivePath) {
        color = "#0052d9";
        opacity = 1;
        strokeWidth = 2.3;
        dashed = false;
      } else {
        color = "#cbd5e1";
        opacity = 0.35;
      }
    }
    edges.push({
      id: `${edgeKey}:${edge.kind}`,
      source: edge.source,
      target: edge.target,
      type: "topology",
      data: { path, active: Boolean(activePath && onActivePath) },
      style: {
        stroke: color,
        strokeWidth,
        strokeDasharray: dashed ? "5 4" : undefined,
        opacity,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color,
        width: 15,
        height: 15,
      },
    });
  });

  return { nodes, edges };
}
