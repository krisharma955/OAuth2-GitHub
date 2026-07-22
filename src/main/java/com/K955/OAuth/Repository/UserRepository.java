package com.K955.OAuth.Repository;

import com.K955.OAuth.Entity.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByGitHubId(Long gitHubId);

}
