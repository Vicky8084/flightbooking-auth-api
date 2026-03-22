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

import java.util.HashSet;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final DbApiClient dbApiClient;
    private final JwtUtil jwtUtil;
    private final PasswordEncoder passwordEncoder;

    // For token blacklist
    private final Set<String> tokenBlacklist = new HashSet<>();

    /**
     * LOGIN ENDPOINT - ✅ USES UserWithPassword for password verification
     */
    public AuthResponse login(LoginRequest request) {
        try {
            // ✅ Use endpoint that returns password for verification
            UserWithPassword user = dbApiClient.getUserWithPasswordByEmail(request.getEmail());

            if (user == null) {
                throw new CustomExceptions.InvalidCredentialsException("Invalid email or password");
            }

            // Check if user is active
            if (!user.isActive() || !"ACTIVE".equals(user.getStatus())) {
                throw new CustomExceptions.UnauthorizedException("Account is not active. Status: " + user.getStatus());
            }

            // ✅ VERIFY PASSWORD USING BCRYPT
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

        } catch (Exception e) {
            throw new CustomExceptions.InvalidCredentialsException("Invalid email or password");
        }
    }

    /**
     * TOKEN VALIDATION - ✅ Uses UserResponse (no password)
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
     * REFRESH TOKEN - ✅ Uses UserResponse (no password)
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
            // Get fresh user data from DB API (no password needed)
            UserResponse user = dbApiClient.getUserById(userId);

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
     * LOGOUT - ✅ WORKING
     */
    public void logout(String token) {
        tokenBlacklist.add(token);
    }

    /**
     * FORGOT PASSWORD - ✅ Uses UserResponse (no password needed)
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
     * RESET PASSWORD - ✅ WORKING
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
}