package auth_api.auth_api.dto.response;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * ✅ INTERNAL USE ONLY - For Auth API to receive password from DB API
 * This DTO is used ONLY for login verification and should never be exposed to clients
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class UserWithPassword {
    private Long id;
    private String email;
    private String password;  // Only for authentication verification
    private String fullName;
    private String phoneNumber;
    private String role;
    private Long airlineId;
    private String airlineName;
    private String status;
    private boolean isActive;
}