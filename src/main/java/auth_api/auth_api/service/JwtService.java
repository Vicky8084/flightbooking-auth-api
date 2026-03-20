package auth_api.auth_api.service;

import auth_api.auth_api.dto.response.UserResponse;
import auth_api.auth_api.security.JwtUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class JwtService {

    private final JwtUtil jwtUtil;

    public String generateTokenFromUser(UserResponse user) {
        return jwtUtil.generateToken(
                user.getId(),
                user.getEmail(),
                user.getRole(),
                user.getStatus(),
                user.getAirlineId()
        );
    }

    public String generateRefreshTokenFromUser(UserResponse user) {
        return jwtUtil.generateRefreshToken(user.getId(), user.getEmail());
    }

    public Long getUserIdFromToken(String token) {
        return jwtUtil.extractUserId(token);
    }

    public String getRoleFromToken(String token) {
        return jwtUtil.extractRole(token);
    }

    public boolean isTokenValid(String token) {
        return jwtUtil.validateToken(token) && !jwtUtil.isTokenExpired(token);
    }
}
