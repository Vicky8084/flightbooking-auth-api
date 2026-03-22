package auth_api.auth_api.dto.response;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class UserWithPassword {
    private Long id;
    private String email;
    private String password;
    private String fullName;
    private String phoneNumber;
    private String role;
    private Long airlineId;
    private String airlineName;
    private String status;
    private boolean isActive;
}