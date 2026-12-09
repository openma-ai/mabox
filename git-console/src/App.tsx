import { Navigate, Route, Routes } from "react-router";

import { AppShell } from "@/components/AppShell";
import { ChangeDetailPage } from "@/pages/ChangeDetailPage";
import { ChangesListPage } from "@/pages/ChangesListPage";
import { IssuesRunnerPage } from "@/pages/IssuesRunnerPage";
import { MergeQueuePage } from "@/pages/MergeQueuePage";
import { RefsWalPage } from "@/pages/RefsWalPage";
import { ReposPage } from "@/pages/ReposPage";
import { TrajectoriesPage } from "@/pages/TrajectoriesPage";

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<ReposPage />} />
        <Route path="changes" element={<ChangesListPage />} />
        <Route path="changes/:id" element={<ChangeDetailPage />} />
        <Route path="issues" element={<IssuesRunnerPage />} />
        <Route path="queue" element={<MergeQueuePage />} />
        <Route path="trajectories" element={<TrajectoriesPage />} />
        <Route path="refs" element={<RefsWalPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
