import { userModel } from "../models/user.models.js";
import crypto from "crypto";
import jwt from "jsonwebtoken";
import config from "../config/config.js";
import { sessionModel } from "../models/session.models.js";
import nodemailer from "nodemailer";

export const register = async function (req, res) {
  try {
    const { username, email, password } = req.body;

    const isAlreadyRegister = await userModel.findOne({
      $or: [{ username }, { email }],
    });

    if (isAlreadyRegister) {
      return res.status(409).json({
        message: "Username or Email already exists",
      });
    }

    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    const otpExpires = new Date(Date.now() + 10 * 60 * 1000);

    const hashedPass = crypto
      .createHash("sha256")
      .update(password)
      .digest("hex");
    
    const user = await userModel.create({
      username,
      email,
      password: hashedPass,
      otp,
      otpExpires,
    });

    try {
      const transporter = nodemailer.createTransport({
        service: "gmail",
        auth: {
          user: config.EMAIL_USER,
          pass: config.EMAIL_PASS,
        },
      });

      // ✅ FIX: Use await instead of callback
      await transporter.sendMail({
        from: config.EMAIL_USER,
        to: email,
        subject: "Your OTP for Registration",
        text: `Your OTP for registration is: ${otp}. It is valid for 10 minutes.`,
      });

      // ✅ Only send response if email succeeds
      return res.status(200).json({
        message: "OTP sent to your email. Please verify to complete registration.",
        email: email, // Let frontend know where to send OTP
      });

    } catch (emailError) {
      console.error("Email error:", emailError);
      // ✅ FIX: Delete user if email fails
      await userModel.deleteOne({ _id: user._id });
      return res.status(500).json({
        message: "Failed to send OTP. Please try again later.",
      });
    }

  } catch (error) {
    console.error("Registration error:", error);
    res.status(500).json({ message: "Registration failed" });
  }
};

export const verifyOtp = async function (req, res) {
  try {
    const { email, otp } = req.body;

    const user = await userModel.findOne({ email });

    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    // ✅ Check if OTP exists (not already verified)
    if (!user.otp || !user.otpExpires) {
      return res.status(400).json({
        message: "OTP not found or already verified",
      });
    }

    if (user.otp !== otp) {
      return res.status(400).json({
        message: "Invalid OTP",
      });
    }

    // ✅ FIX: Check expiry correctly
    if (new Date() > user.otpExpires) {
      return res.status(400).json({
        message: "OTP expired",
      });
    }

    // Clear OTP after verification
    user.otp = null;
    user.otpExpires = null;
    await user.save();

    // ✅ FIX: Create tokens AFTER verification (not before!)
    const refreshToken = jwt.sign(
      { id: user._id },
      config.JWT_SECRET,
      { expiresIn: "7d" }
    );

    const refreshTokenHash = crypto
      .createHash("sha256")
      .update(refreshToken)
      .digest("hex");

    const session = await sessionModel.create({
      user: user._id,
      refreshTokenHash,
      ip: req.ip,
      userAgent: req.headers["user-agent"],
    });

    const accessToken = jwt.sign(
      { id: user._id, sessionId: session._id },
      config.JWT_SECRET,
      { expiresIn: "15m" }
    );

    res.cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    res.status(200).json({
      message: "OTP verified successfully. Registration complete.",
      user: {
        username: user.username,
        email: user.email,
      },
      token: accessToken, // ✅ Only send token after verification
    });

  } catch (error) {
    console.error("Verification error:", error);
    res.status(500).json({ message: "OTP verification failed" });
  }
};

export const logIn = async function (req, res) {
  const { email, password } = req.body;
  const user = await userModel.findOne({
    email,
  });

  if (!user) {
    return res.status(401).json({
      message: "Invalid email or password",
    });
  }

  const hashedPassword = crypto
    .createHash("sha256")
    .update(password)
    .digest("hex");
  const isValidPass = hashedPassword === user.password;
  if (!isValidPass) {
    return res.status(401).json({
      message: "Invalid email or password",
    });
  }
  const refreshToken = jwt.sign(
    {
      id: user._id,
    },
    config.JWT_SECRET,
    {
      expiresIn: "7d",
    }
  );

  const refreshTokenHash = crypto
    .createHash("sha256")
    .update(refreshToken)
    .digest("hex");
  const session = await sessionModel.create({
    user: user._id,
    refreshTokenHash,
    ip: req.ip,
    userAgent: req.headers["user-agent"],
  });
  const accessToken = jwt.sign(
    {
      id: user._id,
      sessionId: session._id,
    },
    config.JWT_SECRET,
    {
      expiresIn: "10min",
    }
  );
  res.cookie("refreshToken", refreshToken, {
      httponly: true,
      secure: true,
      sameSite: "strict",
      maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
    });
    return res.status(200).json({
      message: "Logged in successfully",
      user: {
        username : user.username,
        email    : user.email
      },
      accessToken
    });
};

export const getMe = async function (req, res) {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({
      message: "Token not found",
    });
  }

  const { id } = jwt.verify(token, config.JWT_SECRET);

  const user = await userModel.findById(id);
  if (!user) {
    return res.status(200).json({
      message: "user not found",
    });
  }

  return res.status(200).json({
    message: "User fetched successfully",
    user,
  });
};

export const refreshToken = async function (req, res) {
  // Extract the refresh token from the cookies
  const refreshToken = req.cookies.refreshToken;

  // If no refresh token is found, return a 401 Unauthorized response
  if (!refreshToken) {
    return res.status(401).json({
      message: "refresh token not found",
    });
  }

  try {
    // Verify the refresh token using the JWT secret
    const decoded = jwt.verify(refreshToken, config.JWT_SECRET);

    // Hash the raw refresh token to compare it with the stored hash in the database
    const refreshTokenHash = crypto
      .createHash("sha256")
      .update(refreshToken) // Hash the raw token, not the decoded payload
      .digest("hex");

    // Find the session in the database where the refresh token hash matches and is not revoked
    const session = await sessionModel.findOne({
      refreshTokenHash,
      revoke: false,
    });

    // If no valid session is found, return a 401 Unauthorized response
    if (!session) {
      return res.status(401).json({
        message: "Invalid refresh token",
      });
    }

    // Generate a new access token with the user's ID
    const accessToken = jwt.sign(
      {
        id: decoded.id, // Use the user ID from the decoded refresh token
      },
      config.JWT_SECRET,
      {
        expiresIn: "15m", // Access token expires in 15 minutes
      }
    );

    // Generate a new refresh token with the user's ID
    const newRefreshToken = jwt.sign(
      {
        id: decoded.id, // Use the user ID from the decoded refresh token
      },
      config.JWT_SECRET,
      {
        expiresIn: "7d", // Refresh token expires in 7 days
      }
    );

    // Hash the new refresh token to store it in the database
    const newRefreshTokenHash = crypto
      .createHash("sha256")
      .update(newRefreshToken)
      .digest("hex");

    // Update the session with the new refresh token hash
    session.refreshTokenHash = newRefreshTokenHash;
    await session.save(); // Save the updated session in the database

    // Set the new refresh token in the cookies with secure options
    res.cookie("refreshToken", newRefreshToken, {
      httpOnly: true, // Prevent client-side JavaScript from accessing the cookie
      secure: true, // Ensure the cookie is sent over HTTPS
      sameSite: "strict", // Prevent CSRF attacks by restricting cross-site requests
      maxAge: 7 * 24 * 60 * 60 * 1000, // Cookie expires in 7 days
    });

    // Respond with the new access token and a success message
    res.status(200).json({
      message: "Access token generate successfully",
      accessToken,
    });
  } catch (error) {
    // Handle errors (e.g., invalid token, expired token) and return a 401 Unauthorized response
    return res.status(401).json({
      message: "Invalid or expired refresh token",
    });
  }
};

export const logOut = async function (req, res) {
  // Extract the refresh token from the cookies
  const refreshToken = req.cookies.refreshToken;
    // If no refresh token is found, return a 401 Unauthorized response

  if (!refreshToken) {
    return res.status(401).json({
      message: "refresh token not found",
    });
  }
    // Hash the raw refresh token to compare it with the stored hash in the database
  const refreshTokenHash = crypto
    .createHash("sha256")
    .update(refreshToken)
    .digest("hex");

  // Find the session in the database where the refresh token hash matches and is not revoked
  const session = await sessionModel.findOne({
    $or: [
      { refreshTokenHash, revoke: false }, // Match the current refresh token
      { revoke: false }, // Match any active session
    ],
  });


  if (!session) {
    return res.status(401).json({
      message: "Invalid refresh token",
    });
  }

  session.revoke = true;
  await session.save();
  res.clearCookie("refreshToken");
  res.status(200).json({
    message: "Logged out successfully",
  });
};

export const logOutAll = async function (req, res) {
  try {
    // Extract the refresh token from the cookies
    const refreshToken = req.cookies.refreshToken;

    // If no refresh token is found, return a 400 Bad Request response
    if (!refreshToken) {
      return res.status(400).json({
        message: "Refresh token not found",
      });
    }

    // Verify the refresh token to extract the user ID
    let decoded;
    try {
      decoded = jwt.verify(refreshToken, config.JWT_SECRET);
    } catch (error) {
      return res.status(401).json({
        message: "Invalid or expired refresh token",
      });
    }

    // Revoke all active sessions for the user
    const result = await sessionModel.updateMany(
      {
        user: decoded.id, // Match all sessions for the user
        revoke: false, // Only revoke active sessions
      },
      {
        revoke: true, // Set revoke to true to invalidate the sessions
      }
    );

    // Clear the refresh token cookie from the client
    res.clearCookie("refreshToken");

    // Respond with a success message
    res.status(200).json({
      message: `Logged out from all devices. Revoked ${result.modifiedCount} sessions.`,
    });
  } catch (error) {
    // Handle unexpected errors
    console.error("Error during logout from all devices:", error);
    res.status(500).json({
      message: "An error occurred while logging out from all devices",
    });
  }
};