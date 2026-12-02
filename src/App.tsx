import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ProtectedRoute } from './components/ProtectedRoute';
import { AuthProvider } from './contexts/AuthContext';
import { ToastProvider } from './contexts/ToastContext';
import { DashboardLayout } from './layouts/DashboardLayout';

import ForgotPasswordPage from './pages/ForgotPasswordPage';
import LandingPage from './pages/LandingPage';
import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import ResetPasswordPage from './pages/ResetPasswordPage';

import ActiveSessionsPage from './pages/employee/ActiveSessionsPage';
import EmployeeOverviewPage from './pages/employee/EmployeeOverviewPage';
import LoginHistoryPage from './pages/employee/LoginHistoryPage';
import NotificationsPage from './pages/employee/NotificationsPage';
import ProfilePage from './pages/employee/ProfilePage';
import SecuritySettingsPage from './pages/employee/SecuritySettingsPage';

import AdminDashboardPage from './pages/admin/AdminDashboardPage';
import AttackLabPage from './pages/admin/AttackLabPage';
import MitmProtectionPage from './pages/admin/MitmProtectionPage';
import ReplayProtectionPage from './pages/admin/ReplayProtectionPage';
import ReportsPage from './pages/admin/ReportsPage';
import SecurityLogsPage from './pages/admin/SecurityLogsPage';
import SessionSecurityPage from './pages/admin/SessionSecurityPage';
import SystemSettingsPage from './pages/admin/SystemSettingsPage';
import ThreatMonitoringPage from './pages/admin/ThreatMonitoringPage';
import UserManagementPage from './pages/admin/UserManagementPage';

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            {/* Public Routes */}
            <Route path="/" element={<LandingPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/forgot-password" element={<ForgotPasswordPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />

            {/* Employee Protected Routes */}
            <Route
              path="/dashboard"
              element={
                <ProtectedRoute>
                  <DashboardLayout mode="employee">
                    <EmployeeOverviewPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/profile"
              element={
                <ProtectedRoute>
                  <DashboardLayout mode="employee">
                    <ProfilePage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/security-settings"
              element={
                <ProtectedRoute>
                  <DashboardLayout mode="employee">
                    <SecuritySettingsPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/active-sessions"
              element={
                <ProtectedRoute>
                  <DashboardLayout mode="employee">
                    <ActiveSessionsPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/login-history"
              element={
                <ProtectedRoute>
                  <DashboardLayout mode="employee">
                    <LoginHistoryPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/notifications"
              element={
                <ProtectedRoute>
                  <DashboardLayout mode="employee">
                    <NotificationsPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />

            {/* Admin Protected Routes */}
            <Route
              path="/admin"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <AdminDashboardPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/users"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <UserManagementPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/mitm-protection"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <MitmProtectionPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/session-security"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <SessionSecurityPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/replay-protection"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <ReplayProtectionPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/attack-lab"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <AttackLabPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/threat-monitoring"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <ThreatMonitoringPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/security-logs"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <SecurityLogsPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/reports"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <ReportsPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/settings"
              element={
                <ProtectedRoute requiredRole="admin">
                  <DashboardLayout mode="admin">
                    <SystemSettingsPage />
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />

            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ToastProvider>
  );
}
