import React, { useMemo, useState } from "react";
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "./Button";

export interface ColumnDef<T> {
  key: string;
  header: string;
  sortable?: boolean;
  sortValue?: (row: T) => string | number;
  wrap?: boolean;
  render: (row: T) => React.ReactNode;
}

export function DataTable<T>({
  data,
  columns,
  rowKey,
  selectedKey,
  onRowClick,
  compact = false,
  pageSize = 12,
  emptyState,
  toolbarRight,
}: {
  data: T[];
  columns: ColumnDef<T>[];
  rowKey: (row: T) => string;
  selectedKey?: string | null;
  onRowClick?: (row: T) => void;
  compact?: boolean;
  pageSize?: number;
  emptyState?: React.ReactNode;
  toolbarRight?: React.ReactNode;
}) {
  const [sortCol, setSortCol] = useState<string | null>(null);
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [page, setPage] = useState(0);

  const sorted = useMemo(() => {
    if (!sortCol) return data;
    const col = columns.find((c) => c.key === sortCol);
    if (!col?.sortValue) return data;
    const getter = col.sortValue;
    return [...data].sort((a, b) => {
      const av = getter(a);
      const bv = getter(b);
      if (av === bv) return 0;
      const cmp = av < bv ? -1 : 1;
      return sortDir === "asc" ? cmp : -cmp;
    });
  }, [data, columns, sortCol, sortDir]);

  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const safePage = Math.min(page, totalPages - 1);
  const slice = sorted.slice(safePage * pageSize, (safePage + 1) * pageSize);

  const toggleSort = (key: string) => {
    setPage(0);
    if (sortCol === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortCol(key);
      setSortDir("desc");
    }
  };

  if (data.length === 0 && emptyState) {
    return <>{emptyState}</>;
  }

  return (
    <div className="snl-table-shell">
      <div className="snl-table-scroll">
        <table className={`snl-table ${compact ? "is-compact" : ""}`.trim()}>
          <thead>
            <tr>
              {columns.map((col) => (
                <th key={col.key}>
                  {col.sortable && col.sortValue ? (
                    <button
                      type="button"
                      className="snl-table-sort-btn"
                      onClick={() => toggleSort(col.key)}
                    >
                      <span>{col.header}</span>
                      {sortCol === col.key &&
                        (sortDir === "asc" ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}
                    </button>
                  ) : (
                    col.header
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {slice.map((row) => {
              const id = rowKey(row);
              const isSelected = selectedKey === id;
              return (
                <tr
                  key={id}
                  className={[
                    onRowClick ? "is-clickable" : "",
                    isSelected ? "is-selected" : "",
                  ]
                    .filter(Boolean)
                    .join(" ")}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  tabIndex={onRowClick ? 0 : undefined}
                  onKeyDown={
                    onRowClick
                      ? (e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            onRowClick(row);
                          }
                        }
                      : undefined
                  }
                >
                  {columns.map((col) => (
                    <td key={col.key} className={col.wrap ? "is-wrap" : undefined}>
                      {col.render(row)}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="snl-table-footer">
        <span className="tabular">
          Showing {sorted.length === 0 ? 0 : safePage * pageSize + 1}–
          {Math.min((safePage + 1) * pageSize, sorted.length)} of {sorted.length}
        </span>
        <div className="snl-row">
          {toolbarRight}
          {totalPages > 1 && (
            <div className="snl-row">
              <Button
                size="sm"
                variant="ghost"
                aria-label="Previous page"
                disabled={safePage === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
              >
                <ChevronLeft size={14} />
              </Button>
              <span className="mono snl-text-xs">
                {safePage + 1} / {totalPages}
              </span>
              <Button
                size="sm"
                variant="ghost"
                aria-label="Next page"
                disabled={safePage >= totalPages - 1}
                onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              >
                <ChevronRight size={14} />
              </Button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
