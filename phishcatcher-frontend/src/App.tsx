import { BrowserRouter, Routes, Route } from "react-router-dom";
import { AuthProvider } from "./context/AuthContext";
import ProtectedRoute from "./components/ProtectedRoute";
import LandingPage from "./pages/LandingPage";
import LearnMorePage from "./pages/LearnMorePage";
import ScannerPage from "./pages/ScannerPage";
import WebsiteAnalysisResult from "./pages/WebsiteAnalysisResult";
import LoginPage from "./pages/LoginPage";
import SignupPage from "./pages/SignupPage";
import ScanHistoryPage from "./pages/ScanHistoryPage";

function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/learn-more" element={<LearnMorePage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/signup" element={<SignupPage />} />
          <Route path="/scanner" element={<ScannerPage />} />
          <Route path="/website-analysis-result" element={<WebsiteAnalysisResult />} />
          <Route
            path="/history"
            element={
              <ProtectedRoute>
                <ScanHistoryPage />
              </ProtectedRoute>
            }
          />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
