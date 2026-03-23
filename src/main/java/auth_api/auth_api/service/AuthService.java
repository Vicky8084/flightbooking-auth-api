package auth_api.auth_api.service;

import auth_api.auth_api.client.DbApiClient;
import auth_api.auth_api.client.NotificationApiClient;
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
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthService {

    private final DbApiClient dbApiClient;
    private final JwtUtil jwtUtil;
    private final PasswordEncoder passwordEncoder;
    private final StringRedisTemplate redisTemplate;
    private final NotificationApiClient notificationApiClient;

    private static final String TOKEN_BLACKLIST_PREFIX = "BLACKLISTED_TOKEN:";
    private static final String RESET_TOKEN_PREFIX = "RESET_TOKEN:";
    private static final int RESET_TOKEN_EXPIRY_MINUTES = 30;

    /**
     * LOGIN - Check if user is ACTIVE
     */
    public AuthResponse login(LoginRequest request) {
        log.info("Login attempt for email: {}", request.getEmail());

        try {
            // Get user with password from DB API
            UserWithPassword user = dbApiClient.getUserWithPasswordByEmail(request.getEmail());

            if (user == null) {
                throw new CustomExceptions.InvalidCredentialsException("Invalid email or password");
            }

            // Check if user is ACTIVE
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

            log.info("✅ Login successful for user: {}", user.getEmail());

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
            log.error("Login failed for email: {}", request.getEmail(), e);
            throw new CustomExceptions.InvalidCredentialsException("Invalid email or password");
        }
    }

    /**
     * REFRESH TOKEN
     */
    public AuthResponse refreshToken(RefreshTokenRequest request) {
        String refreshToken = request.getRefreshToken();

        // Validate refresh token
        if (!jwtUtil.validateToken(refreshToken)) {
            throw new CustomExceptions.InvalidTokenException("Invalid refresh token");
        }

        // Check if token is blacklisted
        String blacklistKey = TOKEN_BLACKLIST_PREFIX + refreshToken;
        if (Boolean.TRUE.equals(redisTemplate.hasKey(blacklistKey))) {
            throw new CustomExceptions.InvalidTokenException("Refresh token has been revoked");
        }

        // Extract user ID from refresh token
        Long userId = jwtUtil.extractUserId(refreshToken);
        String email = jwtUtil.extractUsername(refreshToken);

        try {
            // Get fresh user data from DB API
            UserResponse user = dbApiClient.getUserById(userId);

            // Check if user is still ACTIVE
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

            log.info("✅ Token refreshed for user: {}", user.getEmail());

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
            log.error("Refresh token failed for user ID: {}", userId, e);
            throw new CustomExceptions.UserNotFoundException("User not found");
        }
    }

    /**
     * VALIDATE TOKEN
     */
    public ValidateTokenResponse validateToken(ValidateTokenRequest request) {
        String token = request.getToken();

        // Check if token is blacklisted
        String blacklistKey = TOKEN_BLACKLIST_PREFIX + token;
        if (Boolean.TRUE.equals(redisTemplate.hasKey(blacklistKey))) {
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
     * LOGOUT - Blacklist token in Redis
     */
    public void logout(String token) {
        try {
            // Get token expiration time
            java.util.Date expiration = jwtUtil.extractExpiration(token);
            if (expiration != null) {
                long ttlMillis = expiration.getTime() - System.currentTimeMillis();

                if (ttlMillis > 0) {
                    String blacklistKey = TOKEN_BLACKLIST_PREFIX + token;
                    redisTemplate.opsForValue().set(blacklistKey, "revoked", ttlMillis, TimeUnit.MILLISECONDS);
                    log.info("Token blacklisted, will expire in {} ms", ttlMillis);
                }
            }
        } catch (Exception e) {
            log.error("Error during logout: {}", e.getMessage());
            // Still consider logout successful even if Redis fails
        }
    }

    /**
     * FORGOT PASSWORD - Send OTP via Notification API
     */
    public void forgotPassword(String email) {
        log.info("Forgot password request for email: {}", email);

        try {
            UserResponse user = dbApiClient.getUserByEmail(email);
            if (user == null) {
                log.warn("Forgot password request for non-existent email: {}", email);
                // Don't throw exception for security - just return silently
                return;
            }

            // Generate password reset OTP
            Map<String, Object> otpRequest = new HashMap<>();
            otpRequest.put("email", email);
            otpRequest.put("name", user.getFullName());
            otpRequest.put("type", "PASSWORD_RESET");

            // Call Notification API to generate and send OTP
            notificationApiClient.generateOtp(otpRequest);

            log.info("✅ Password reset OTP sent to: {}", email);

        } catch (Exception e) {
            log.error("Forgot password failed for email: {}", email, e);
            // Don't throw exception for security
        }
    }

    /**
     * RESET PASSWORD - Verify OTP and update password
     */
    public void resetPassword(String email, String otp, String newPassword) {
        log.info("Reset password request for email: {}", email);

        try {
            // Verify OTP with Notification API
            Map<String, Object> verifyRequest = new HashMap<>();
            verifyRequest.put("email", email);
            verifyRequest.put("otp", otp);

            Map<String, Object> verificationResponse = notificationApiClient.verifyOtp(verifyRequest);

            if (verificationResponse == null || !Boolean.TRUE.equals(verificationResponse.get("success"))) {
                throw new CustomExceptions.InvalidTokenException("Invalid or expired OTP");
            }

            // Get user from DB
            UserResponse user = dbApiClient.getUserByEmail(email);
            if (user == null) {
                throw new CustomExceptions.UserNotFoundException("User not found");
            }

            // Encrypt new password
            String encryptedPassword = passwordEncoder.encode(newPassword);

            // Update password in DB API
            dbApiClient.updatePassword(user.getId(), encryptedPassword);

            log.info("✅ Password reset successful for user: {}", email);

        } catch (CustomExceptions.InvalidTokenException e) {
            throw e;
        } catch (Exception e) {
            log.error("Reset password failed for email: {}", email, e);
            throw new CustomExceptions.BadRequestException("Unable to reset password");
        }
    }

    /**
     * GET USER FROM TOKEN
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
}