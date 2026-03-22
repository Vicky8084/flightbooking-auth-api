package auth_api.auth_api.service;

import auth_api.auth_api.client.DbApiClient;
import auth_api.auth_api.dto.request.LoginRequest;
import auth_api.auth_api.dto.request.RefreshTokenRequest;
import auth_api.auth_api.dto.request.ValidateTokenRequest;
import auth_api.auth_api.dto.response.AuthResponse;
import auth_api.auth_api.dto.response.UserResponse;
import auth_api.auth_api.dto.response.UserWithPassword;
import auth_api.auth_api.dto.response.ValidateTokenResponse;
import auth_api.auth_api.exception.CustomExceptions;
import auth_api.auth_api.security.JwtUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final DbApiClient dbApiClient;
    private final JwtUtil jwtUtil;
    private final PasswordEncoder passwordEncoder;

    private final Set<String> tokenBlacklist = new HashSet<>();

    /**
     * ✅ LOGIN - Check if user is ACTIVE
     */
    // auth_api/auth_api/service/AuthService.java

    public AuthResponse login(LoginRequest request) {
        try {
            // Get user with password from DB API
            UserWithPassword user = dbApiClient.getUserWithPasswordByEmail(request.getEmail());

            if (user == null) {
                throw new CustomExceptions.InvalidCredentialsException("Invalid email or password");
            }

            // ✅ ✅ ✅ CRITICAL FIX: Check if user is ACTIVE
            if (!"ACTIVE".equals(user.getStatus())) {
                String message;
                if ("PENDING".equals(user.getStatus())) {
                    message = "Your account is pending approval. Please wait for admin approval.";
                } else if ("REJECTED".equals(user.getStatus())) {
                    message = "Your account has been rejected. Please contact support.";
                } else if ("SUSPENDED".equals(user.getStatus())) {
                    message = "Your account has been suspended. Please contact support.";
                } else {
                    message = "Account is not active. Status: " + user.getStatus();
                }
                throw new CustomExceptions.UnauthorizedException(message);
            }

            // Verify password
            if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
                throw new CustomExceptions.InvalidCredentialsException("Invalid email or password");
            }

            // Generate tokens
            String token = jwtUtil.generateToken(
                    user.getId(),
                    user.getEmail(),
                    user.getRole(),
                    user.getStatus(),
                    user.getAirlineId()
            );

            String refreshToken = jwtUtil.generateRefreshToken(user.getId(), user.getEmail());

            return AuthResponse.builder()
                    .token(token)
                    .refreshToken(refreshToken)
                    .userId(user.getId())
                    .email(user.getEmail())
                    .fullName(user.getFullName())
                    .role(user.getRole())
                    .status(user.getStatus())
                    .airlineId(user.getAirlineId())
                    .expiresIn(86400000L)
                    .message("Login successful")
                    .build();

        } catch (CustomExceptions.UnauthorizedException e) {
            throw e;
        } catch (Exception e) {
            throw new CustomExceptions.InvalidCredentialsException("Invalid email or password");
        }
    }

    /**
     * ✅ REFRESH TOKEN
     */
    public AuthResponse refreshToken(RefreshTokenRequest request) {
        String refreshToken = request.getRefreshToken();

        // Validate refresh token
        if (!jwtUtil.validateToken(refreshToken)) {
            throw new CustomExceptions.InvalidTokenException("Invalid refresh token");
        }

        // Check if token is blacklisted
        if (tokenBlacklist.contains(refreshToken)) {
            throw new CustomExceptions.InvalidTokenException("Refresh token has been revoked");
        }

        // Extract user ID from refresh token
        Long userId = jwtUtil.extractUserId(refreshToken);
        String email = jwtUtil.extractUsername(refreshToken);

        try {
            // Get fresh user data from DB API
            UserResponse user = dbApiClient.getUserById(userId);

            // ✅ Check if user is still ACTIVE
            if (!"ACTIVE".equals(user.getStatus())) {
                throw new CustomExceptions.UnauthorizedException("Account is not active. Status: " + user.getStatus());
            }

            // Generate new tokens
            String newToken = jwtUtil.generateToken(
                    user.getId(),
                    user.getEmail(),
                    user.getRole(),
                    user.getStatus(),
                    user.getAirlineId()
            );

            String newRefreshToken = jwtUtil.generateRefreshToken(user.getId(), user.getEmail());

            return AuthResponse.builder()
                    .token(newToken)
                    .refreshToken(newRefreshToken)
                    .userId(user.getId())
                    .email(user.getEmail())
                    .fullName(user.getFullName())
                    .role(user.getRole())
                    .status(user.getStatus())
                    .airlineId(user.getAirlineId())
                    .expiresIn(86400000L)
                    .message("Token refreshed successfully")
                    .build();

        } catch (Exception e) {
            throw new CustomExceptions.UserNotFoundException("User not found");
        }
    }

    /**
     * ✅ VALIDATE TOKEN
     */
    public ValidateTokenResponse validateToken(ValidateTokenRequest request) {
        String token = request.getToken();

        // Check if token is blacklisted
        if (tokenBlacklist.contains(token)) {
            return ValidateTokenResponse.builder()
                    .valid(false)
                    .message("Token has been revoked")
                    .build();
        }

        // Validate token
        if (!jwtUtil.validateToken(token)) {
            return ValidateTokenResponse.builder()
                    .valid(false)
                    .message("Invalid or expired token")
                    .build();
        }

        // Extract user info from token
        Long userId = jwtUtil.extractUserId(token);
        String email = jwtUtil.extractUsername(token);
        String role = jwtUtil.extractRole(token);
        String status = jwtUtil.extractStatus(token);
        Long airlineId = jwtUtil.extractAirlineId(token);

        return ValidateTokenResponse.builder()
                .valid(true)
                .userId(userId)
                .email(email)
                .role(role)
                .status(status)
                .airlineId(airlineId)
                .message("Token is valid")
                .build();
    }

    /**
     * ✅ LOGOUT - Blacklist token
     */
    public void logout(String token) {
        tokenBlacklist.add(token);
    }

    /**
     * ✅ FORGOT PASSWORD
     */
    public void forgotPassword(String email) {
        try {
            UserResponse user = dbApiClient.getUserByEmail(email);
            if (user == null) {
                throw new CustomExceptions.UserNotFoundException("User not found");
            }

            // Generate password reset token
            String resetToken = jwtUtil.generateToken(
                    user.getId(),
                    user.getEmail(),
                    "RESET",
                    "ACTIVE",
                    null
            );

            // TODO: Send email with reset token via Notification API
            System.out.println("Reset token for " + email + ": " + resetToken);
            System.out.println("Reset link: http://localhost:8083/api/auth/reset-password?token=" + resetToken);

        } catch (Exception e) {
            // Don't reveal if user exists or not
            throw new CustomExceptions.BadRequestException("Unable to process request");
        }
    }

    /**
     * ✅ RESET PASSWORD
     */
    public void resetPassword(String token, String newPassword) {
        // Validate reset token
        if (!jwtUtil.validateToken(token)) {
            throw new CustomExceptions.InvalidTokenException("Invalid or expired reset token");
        }

        Long userId = jwtUtil.extractUserId(token);
        String role = jwtUtil.extractRole(token);

        if (!"RESET".equals(role)) {
            throw new CustomExceptions.InvalidTokenException("Invalid reset token");
        }

        try {
            // Encrypt new password
            String encryptedPassword = passwordEncoder.encode(newPassword);

            // Update password in DB API
            dbApiClient.updatePassword(userId, encryptedPassword);

            System.out.println("Password reset successful for user ID: " + userId);

        } catch (Exception e) {
            throw new CustomExceptions.BadRequestException("Unable to reset password");
        }
    }

    /**
     * ✅ GET USER FROM TOKEN
     */
    public Map<String, Object> getUserFromToken(String token) {
        if (!jwtUtil.validateToken(token)) {
            throw new CustomExceptions.InvalidCredentialsException("Invalid token");
        }

        Long userId = jwtUtil.extractUserId(token);
        String email = jwtUtil.extractUsername(token);
        String role = jwtUtil.extractRole(token);
        Long airlineId = jwtUtil.extractAirlineId(token);
        String status = jwtUtil.extractStatus(token);

        Map<String, Object> userInfo = new HashMap<>();
        userInfo.put("id", userId);
        userInfo.put("email", email);
        userInfo.put("role", role);
        userInfo.put("airlineId", airlineId);
        userInfo.put("status", status);

        return userInfo;
    }

    // ========== HELPER METHODS ==========

    private Long convertToLong(Object obj) {
        if (obj instanceof Integer) {
            return ((Integer) obj).longValue();
        } else if (obj instanceof Long) {
            return (Long) obj;
        } else if (obj instanceof Number) {
            return ((Number) obj).longValue();
        }
        return null;
    }
}