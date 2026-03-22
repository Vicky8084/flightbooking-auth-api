package auth_api.auth_api.client;

import auth_api.auth_api.dto.response.UserResponse;
import auth_api.auth_api.dto.response.UserWithPassword;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

@FeignClient(name = "db-api", url = "${db.api.url}")
public interface DbApiClient {

    /**
     * ✅ Get user by email WITHOUT password (for general use)
     */
    @GetMapping("/users/email/{email}")
    UserResponse getUserByEmail(@PathVariable("email") String email);

    /**
     * ✅ NEW: Get user with password for authentication
     * Uses internal endpoint that returns password field
     */
    @GetMapping("/users/email/{email}/with-password")
    UserWithPassword getUserWithPasswordByEmail(@PathVariable("email") String email);

    @GetMapping("/users/{id}")
    UserResponse getUserById(@PathVariable("id") Long id);

    @PutMapping("/users/{userId}/password")
    Void updatePassword(@PathVariable("userId") Long userId, @RequestParam("password") String password);
}